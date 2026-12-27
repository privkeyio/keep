// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use crate::network::validate_relay_url;
use crate::persistence::RevokeTargets;
use crate::{BunkerDiscardRefusal, KeepMobile, KeepMobileError};
use keep_nip46::types::{
    ApprovalRequest, ApprovalResult, ClientListing, LogEvent, PairingCommit, RememberDuration,
    ServerCallbacks,
};
use keep_nip46::{
    nostrconnect_requested_grant, FrostSigner, NetworkFrostSigner, NostrConnectRequest, Permission,
    PreGrantedApp, RateLimitConfig, Server, ServerConfig, ServerRelays, SignerHandler,
};
use nostr_sdk::{Kind, PublicKey};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// How long this side waits for the foreign prompt before denying.
///
/// The same 60 seconds keep-cli, keep-web and keep-desktop each apply to their
/// own approval channel, so no answer means a denial on every surface rather
/// than on three of four.
///
/// [`BunkerCallbacks::request_approval`] still requires the implementation to
/// bound its own wait, and keep-android does. This is the backstop for one that
/// does not: without it the contract is unenforceable from here, and an
/// implementation that waits forever keeps the handler's one approval prompt
/// open for good, and no later request from any client can be asked about.
///
/// The platform's own wait has to end before this one. Two timers of the same
/// length started at nearly the same moment let an approval land on the
/// platform side just after this side denied, and a platform that records the
/// approval, such as trusting a client on connect, then holds state this side
/// refused. [`nip46_approval_timeout_secs`] exports the value so a platform
/// can derive its wait from it rather than copy it.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Seconds a bunker request waits for an answer before it is denied. A
/// platform's [`BunkerCallbacks::request_approval`] has to give up sooner.
#[uniffi::export]
pub fn nip46_approval_timeout_secs() -> u64 {
    APPROVAL_TIMEOUT.as_secs()
}

/// How many prompts may be waiting on the platform at once.
///
/// The handler opens one prompt at a time, so more than one is outstanding
/// only when earlier prompts timed out and their threads are still parked in a
/// platform call that never returned. Against such an implementation the
/// threads accumulate at roughly one per [`APPROVAL_TIMEOUT`], each holding a
/// stack, a JVM attachment and a copy of the request, which trades a stalled
/// bunker for memory pressure on the whole app. Past this many, the answer is
/// a refusal without asking.
///
/// keep-android bounds its own wait and caps its own concurrent prompts, so
/// this is not reached in practice; it is the ceiling for an implementation
/// that does neither.
const MAX_OUTSTANDING_APPROVALS: usize = 4;

/// The `action` of the `BunkerLogEvent` a start sends for each client it cut
/// off by revoking every client, when a revoke it owed failed again.
pub(crate) const REVOKED_FOR_OWED_REVOKE: &str = "revoked_with_every_client";

/// The `action` of the `BunkerLogEvent` sent, once per server start, when a
/// pairing on the connect secret is refused because the start could not
/// read the stored grants, so it saves none until a start reads them.
///
/// Like [`UNLISTED_BY_UNFINISHED_PAIRING`], it is sent off the engine's
/// thread, so its order against other events and callbacks is not
/// guaranteed, and the platform re-reads the client list when it gets one.
pub(crate) const PAIRING_REFUSED_GRANTS_UNREAD: &str = "pairing_refused_grants_unread";

/// The `action` of the `BunkerLogEvent` sent when a pairing on the connect
/// secret that did not finish may have taken a listed client off the list,
/// as its unlisting write either landed or reported failure. The client
/// pairs again on the same bunker URL. Its order against other events and
/// callbacks is not guaranteed, so the platform re-reads the client list
/// when it gets one.
pub(crate) const UNLISTED_BY_UNFINISHED_PAIRING: &str = "unlisted_by_unfinished_pairing";

const STATUS_STOPPED: u8 = 0;
const STATUS_STARTING: u8 = 1;
const STATUS_RUNNING: u8 = 2;
const STATUS_ERROR: u8 = 3;

#[derive(uniffi::Enum, Clone, Debug, PartialEq)]
pub enum BunkerStatus {
    Stopped,
    Starting,
    Running,
    Error,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct BunkerLogEvent {
    pub app: String,
    pub action: String,
    pub success: bool,
    pub detail: Option<String>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct BunkerApprovalRequest {
    pub app_pubkey: String,
    pub app_name: String,
    pub method: String,
    pub event_kind: Option<u32>,
    pub event_content: Option<String>,
    pub requested_permissions: Option<String>,
    /// NIP-98 (kind 27235) HTTP-auth target the UI must show so the user is not
    /// approving a blind bearer credential. Present only for kind-27235 sign
    /// requests; `None` otherwise.
    pub http_auth: Option<BunkerHttpAuthDetails>,
}

/// The `u` (URL) and `method` a NIP-98 HTTP-auth signature will authenticate.
/// Render both in the approval prompt; a `None` field means the request omitted
/// that tag and should read as "unspecified", not be hidden.
#[derive(uniffi::Record, Clone, Debug)]
pub struct BunkerHttpAuthDetails {
    pub url: Option<String>,
    pub method: Option<String>,
}

/// How long an approval persists. Mirrors keep-android's
/// `nip55/PermissionEntities.kt::PermissionDuration` and Amber's `RememberType`
/// so the same enum maps cleanly to the existing `Nip46ApprovalScreen` picker.
/// `JustThisTime` is the one-shot default (no grant persisted); `Forever`
/// permanently auto-approves the (app, kind) pair; the timed variants persist
/// a per-(app, kind) grant with the matching expiry.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BunkerRememberDuration {
    JustThisTime,
    OneMinute,
    FiveMinutes,
    TenMinutes,
    OneHour,
    OneDay,
    Forever,
}

impl From<BunkerRememberDuration> for RememberDuration {
    fn from(d: BunkerRememberDuration) -> Self {
        match d {
            BunkerRememberDuration::JustThisTime => RememberDuration::JustThisTime,
            BunkerRememberDuration::OneMinute => RememberDuration::OneMinute,
            BunkerRememberDuration::FiveMinutes => RememberDuration::FiveMinutes,
            BunkerRememberDuration::TenMinutes => RememberDuration::TenMinutes,
            BunkerRememberDuration::OneHour => RememberDuration::OneHour,
            BunkerRememberDuration::OneDay => RememberDuration::OneDay,
            BunkerRememberDuration::Forever => RememberDuration::Forever,
        }
    }
}

/// Result of an approval prompt as returned by the native UI.
///
/// `remember` is honoured on both answers, not only on approval. With
/// `approved=true` and a non-`JustThisTime` duration, a per-(app, kind) grant
/// is persisted and later requests skip the prompt. With `approved=false` and a
/// duration, the refusal is remembered the same way and later requests are
/// refused without prompting, which is what stops a client that retries from
/// re-asking indefinitely.
///
/// A native surface must therefore send `JustThisTime` on rejection unless the
/// user chose a duration for that answer. Passing through a value left over
/// from an earlier interaction would silently create a block nobody asked for.
/// Rejecting with `JustThisTime` records nothing.
#[derive(uniffi::Record, Clone, Copy, Debug)]
pub struct BunkerApprovalResult {
    pub approved: bool,
    pub remember: BunkerRememberDuration,
}

impl From<BunkerApprovalResult> for ApprovalResult {
    fn from(r: BunkerApprovalResult) -> Self {
        ApprovalResult {
            approved: r.approved,
            remember: r.remember.into(),
        }
    }
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ParsedBunkerUrl {
    pub pubkey: String,
    pub relays: Vec<String>,
    pub secret: Option<String>,
}

/// What a `nostrconnect://` request asks for, for the approval prompt. The
/// client's secret is left out on purpose: it never reaches the app. Every
/// field is remote-derived; render them as inert text.
#[derive(uniffi::Record, Clone, Debug)]
pub struct NostrConnectInfo {
    pub client_pubkey: String,
    pub name: Option<String>,
    pub url: Option<String>,
    pub image: Option<String>,
    pub relays: Vec<String>,
    /// The raw `perms` the URI carried. It is not what the client gets:
    /// show `granted_methods` instead.
    pub requested_permissions: Option<String>,
    /// The methods the client is granted when the request is approved as
    /// asked, as canonical names in a fixed order. This is what to show.
    pub granted_methods: Vec<String>,
    /// The client is already listed or registered, so an accept is refused
    /// until it is revoked.
    pub already_connected: bool,
}

impl NostrConnectInfo {
    fn new(request: &NostrConnectRequest, already_connected: bool) -> Self {
        Self {
            client_pubkey: request.client_pubkey.to_hex(),
            name: request.name.clone(),
            url: request.url.clone(),
            image: request.image.clone(),
            relays: request.relays.clone(),
            requested_permissions: request.perms.clone(),
            // What the live engine grants only while its connect grant is
            // this constant, which a test holds.
            granted_methods: nostrconnect_requested_grant(
                BUNKER_CONNECT_GRANT,
                request.perms.as_deref(),
            )
            .method_names()
            .into_iter()
            .map(str::to_owned)
            .collect(),
            already_connected,
        }
    }
}

/// Where a client stands with the bunker.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BunkerClientState {
    /// Registered in the running bunker, with a grant that has not expired.
    Live,
    /// Listed, but the bunker is stopped or holds no grant for it, so its
    /// requests are refused until a start restores its grant or it pairs
    /// again on the current connect secret.
    ListedNotLive,
    /// Not listed, even if the bunker holds it, listed only by an accept no
    /// longer in flight that did not settle, or revoked, alone or with every
    /// client.
    Unauthorized,
}

/// A client that is listed or live. `name` is remote-derived, sanitized and
/// bounded: render it as inert text.
#[derive(uniffi::Record, Clone, Debug)]
pub struct BunkerClientRecord {
    /// Hex.
    pub pubkey: String,
    pub name: String,
    /// The relays a `nostrconnect://` client picked, or none.
    pub relays: Vec<String>,
    /// The client is reached over the bunker's own relays.
    pub uses_bunker_relays: bool,
    /// Unix seconds it was listed at. `None` for a client listed before this
    /// was recorded.
    pub connected_at: Option<u64>,
    /// Unix seconds of the last activity or grant change the running bunker
    /// saw for it, `None` when it is not `Live`.
    pub last_used_at: Option<u64>,
    /// The methods its grant allows, as canonical names in a fixed order.
    pub methods: Vec<String>,
    pub state: BunkerClientState,
    /// The group hex of the account it was read for.
    #[uniffi(default = None)]
    pub account: Option<String>,
}

/// The one-shot marks the app kept from before bunker state was per account.
#[derive(uniffi::Record, Clone, Copy, Debug, Default)]
pub struct LegacyBunkerMarks {
    /// A revoke of every client that had not finished, which rotates the
    /// bunker credentials too so the old URL stays dead.
    pub revoke_all: bool,
    /// A rotation of the bunker credentials still owed.
    pub rotate: bool,
}

/// What `adopt_legacy_bunker_marks` did.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum LegacyMarkAdoption {
    /// No account to apply the marks to, or no mark set.
    NothingToApply,
    /// The marks were applied to `accounts` on this call. Those in `failed`
    /// could not be written and are still to apply: a later call applies
    /// them, and only them. Both lowercase group hex. Each account in
    /// `accounts` got a new transport key and connect secret, so its bunker
    /// URL changed.
    Applied {
        accounts: Vec<String>,
        failed: Vec<String>,
    },
}

/// What the stored config says about the clients, read in one go.
struct ClientConfigSnapshot {
    /// The group the config was read for, lowercase hex.
    group: String,
    listed: HashSet<PublicKey>,
    unsettled: HashSet<PublicKey>,
    pending_revokes: HashSet<PublicKey>,
    pending_revoke_all: bool,
    relays: HashMap<PublicKey, Vec<String>>,
    metadata: HashMap<PublicKey, crate::persistence::StoredClientMetadata>,
    /// What the grants a start would restore are tagged with, when the
    /// share and transport key are known.
    grant_scope: Option<String>,
}

/// How long accepting a `nostrconnect://` request waits on the client's
/// relays, which it dials all at once.
const NOSTRCONNECT_RELAY_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_secs(3)
} else {
    Duration::from_secs(10)
};

/// How long a whole `nostrconnect://` accept may take: the pin checks, the
/// dials and the response.
const NOSTRCONNECT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(20);

/// How long past an accept's deadline the rollback of a failed accept may
/// wait for the relays it joined to be dropped and for the start lock. A
/// rollback that cannot take the lock by then is finished by a thread of its
/// own, so the accept still returns.
const NOSTRCONNECT_ROLLBACK_GRACE: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(2)
};

/// What is left of `deadline`, or `Timeout` once it has passed.
fn time_left(deadline: std::time::Instant) -> Result<Duration, KeepMobileError> {
    deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(KeepMobileError::Timeout)
}

/// Takes `lock` by `deadline`, or `Timeout`. Polled, as a std mutex has no
/// timed lock, so it may be taken up to one poll late; a lock that is
/// constantly retaken could starve it until the deadline.
fn lock_by(
    lock: &std::sync::Mutex<()>,
    deadline: std::time::Instant,
) -> Result<std::sync::MutexGuard<'_, ()>, KeepMobileError> {
    loop {
        match lock.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(time_left(deadline)?.min(Duration::from_millis(10)));
            }
        }
    }
}

/// Tells apart the `nostrconnect://` accepts that list a client.
static NEXT_NOSTRCONNECT_LISTING: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The `nostrconnect://` accept that listed a client and may still roll the
/// listing back, and how far that has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NostrconnectListing {
    id: u64,
    state: ListingState,
}

/// The accepts that may still roll a listing back, keyed by the lowercase
/// hex group the client was listed under and the client, so one account's
/// accept never masks another's.
pub(crate) type NostrconnectListings = HashMap<(String, PublicKey), NostrconnectListing>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListingState {
    /// The accept is still in flight.
    Accepting,
    /// The accept failed and revoked the client, and its rollback is waiting
    /// for the start lock to finish. Nothing else rolls it back meanwhile, so
    /// the rollback still revokes the client on a server started since.
    RollingBack,
    /// The rollback could not finish. The client may still be marked
    /// unsettled on disk, and a start or the next accept finishes the
    /// rollback, from the mark or from this entry while it stands. A
    /// pairing on the connect secret may take the listing over instead,
    /// removing this entry.
    Unfinished,
}

/// The name a `nostrconnect://` client is registered under.
fn nostrconnect_name(request: &NostrConnectRequest) -> String {
    request
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| fallback_client_name(&request.client_pubkey))
}

/// The name a client that gave none is shown under, as the engine names one
/// that sends `connect`.
pub(crate) fn fallback_client_name(client: &PublicKey) -> String {
    format!("App {}", &client.to_hex()[..8])
}

/// The server a `nostrconnect://` accept joins a client to, and what tells
/// that it still serves.
#[derive(Clone)]
struct LiveRelays {
    relays: ServerRelays,
    handler: std::sync::Weak<SignerHandler>,
    proxy: Option<std::net::SocketAddr>,
    /// Whether `proxy` was read from storage when the server started.
    stored_proxy: bool,
    /// The `live_generation` the server started under; a revoke, rotation
    /// or teardown from any handler moves it.
    generation: u64,
    serving: Arc<AtomicBool>,
    /// What the server's persisted grants are tagged with.
    grant_scope: String,
    /// The group the server started for, lowercase hex. Every write it or an
    /// accept on it makes goes to this group's records.
    group: String,
}

/// The bunker last started through any handler, kept on `KeepMobile`.
pub(crate) struct LiveBunker {
    /// Weak, so it dies with the server.
    handler: std::sync::Weak<SignerHandler>,
    /// Cleared by `stop_bunker` and once the server stops, however it stops.
    serving: Arc<AtomicBool>,
    /// The `live_generation` it started under.
    generation: u64,
    /// The group it started for, lowercase hex.
    group: String,
    /// Stops its server once a later start, through any handler, replaces it.
    stop: Arc<tokio::sync::Notify>,
    /// Its start read the stored grants. One that could not, on a cold
    /// start, serves none and saves none, so storage that recovers is not
    /// overwritten.
    grants_read: bool,
    /// Whether a pairing it refused, since its start did not read the
    /// grants, was reported to the platform. Reported once per start.
    told_grants_unread: bool,
}

/// Where a handler keeps its live server's [`LiveRelays`], which the task
/// running that server clears when it ends.
type LiveRelaysSlot = Arc<std::sync::Mutex<Option<LiveRelays>>>;

fn parse_nostrconnect_request(uri: &str) -> Result<NostrConnectRequest, KeepMobileError> {
    keep_nip46::parse_nostrconnect_uri(uri).map_err(|msg| KeepMobileError::InvalidInput { msg })
}

#[uniffi::export]
pub fn parse_bunker_url(url: &str) -> Result<ParsedBunkerUrl, KeepMobileError> {
    let (pubkey, relays, secret) = keep_nip46::parse_bunker_url(url)
        .map_err(|e| KeepMobileError::InvalidRelayUrl { msg: e })?;
    Ok(ParsedBunkerUrl {
        pubkey: pubkey.to_hex(),
        relays,
        secret,
    })
}

/// Why a NIP-46 connect was authorized, asserted by the signer core. The Kotlin
/// consumer should persist a client as authorized only for an explicit-consent
/// reason (`SecretMatched`/`UserApproved`), never for `AutoApproved`, so that
/// authorization does not depend on the callback merely having fired.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectAuthorization {
    SecretMatched,
    UserApproved,
    AutoApproved,
    /// A client still holding a live grant connected again and keeps that
    /// grant. Reconnecting on a live grant neither requires nor consumes the
    /// connect secret, whether or not one is presented. Nothing new was
    /// consented to: do not persist or list the client on it.
    Readmitted,
}

impl From<keep_nip46::types::ConnectAuthorization> for ConnectAuthorization {
    fn from(a: keep_nip46::types::ConnectAuthorization) -> Self {
        match a {
            keep_nip46::types::ConnectAuthorization::SecretMatched => Self::SecretMatched,
            keep_nip46::types::ConnectAuthorization::UserApproved => Self::UserApproved,
            keep_nip46::types::ConnectAuthorization::AutoApproved => Self::AutoApproved,
            keep_nip46::types::ConnectAuthorization::Readmitted => Self::Readmitted,
        }
    }
}

#[uniffi::export(with_foreign)]
pub trait BunkerCallbacks: Send + Sync {
    fn on_log(&self, event: BunkerLogEvent);
    /// Asks the operator to allow one request, blocking the caller until it is
    /// answered.
    ///
    /// The implementation must bound that wait and reject when it expires,
    /// sooner than [`nip46_approval_timeout_secs`]. The NIP-46 handler opens
    /// one approval at a time and handles each client's requests in order, so
    /// a wait that never ends stops every later request from this client and
    /// every later approval from any client.
    ///
    /// That requirement is backed rather than merely stated: an answer that
    /// does not arrive within [`APPROVAL_TIMEOUT`] is treated as a refusal, and
    /// an approval the implementation records after that point is one this
    /// side already refused.
    fn request_approval(&self, request: BunkerApprovalRequest) -> BunkerApprovalResult;
    /// Fired when an app completes the NIP-46 connect handshake. `pubkey` and
    /// `name` are untrusted, remote-derived values: render them as inert text,
    /// never as markup. `authorization` states why the core authorized the
    /// connect; persist authorization only for explicit-consent reasons.
    fn on_connect(&self, pubkey: String, name: String, authorization: ConnectAuthorization);
}

/// One outstanding prompt, released when the platform answers.
struct OutstandingApproval(Arc<AtomicUsize>);

impl OutstandingApproval {
    fn take(count: &Arc<AtomicUsize>) -> Option<Self> {
        count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |in_flight| {
                (in_flight < MAX_OUTSTANDING_APPROVALS).then_some(in_flight + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(count)))
    }
}

impl Drop for OutstandingApproval {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct CallbackBridge {
    callbacks: Arc<dyn BunkerCallbacks>,
    mobile: Arc<KeepMobile>,
    /// How long to wait for the foreign prompt. A field rather than the
    /// constant directly so a test can reach the timeout without taking a
    /// minute to do it.
    approval_timeout: Duration,
    /// The live generation this server started under. An approval that comes
    /// back after the node was torn down is refused, since the server would
    /// otherwise sign it with the share that was deleted or switched away
    /// from: the prompt blocks the server's own task, so the teardown cannot
    /// stop it until the prompt returns.
    generation: u64,
    /// Prompts handed to the platform that have not come back, including the
    /// ones this side has already stopped waiting for.
    outstanding: Arc<AtomicUsize>,
    /// The transport key and group this server serves under, which the grants
    /// it persists are tagged with.
    grant_scope: String,
    /// Cleared by `stop_bunker`, after which this server persists nothing.
    serving: Arc<AtomicBool>,
    /// The group this server started for, lowercase hex.
    group: String,
}

impl CallbackBridge {
    /// A refusal that grants nothing. `JustThisTime` carries no duration, so
    /// the handler cannot turn it into a stored denial or a grant.
    fn refused() -> ApprovalResult {
        ApprovalResult {
            approved: false,
            remember: RememberDuration::JustThisTime,
        }
    }

    /// Whether this server may still write for its account: serving, not
    /// torn down, and still the engine the last start published. A later
    /// start on any handler supersedes it. A pairing commit reads this under
    /// `bunker_config_lock` then `relay_config_lock`, a grant write under
    /// `relay_config_lock`, and a publish holds both while it swaps the live
    /// engine, so each write either lands before that swap or is refused.
    fn is_live_engine(&self) -> bool {
        self.live_grants_read().is_some()
    }

    /// [`Self::is_live_engine`], and its start read the stored grants, so
    /// a snapshot it writes holds them.
    fn saves_grants(&self) -> bool {
        self.live_grants_read() == Some(true)
    }

    /// Whether this is the first pairing this server's start refused for
    /// not having read the grants, marking it told.
    fn first_unread_refusal(&self) -> bool {
        self.mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .filter(|live| Arc::ptr_eq(&live.serving, &self.serving))
            .is_some_and(|live| !std::mem::replace(&mut live.told_grants_unread, true))
    }

    /// While this is the live engine, whether its start read the grants.
    fn live_grants_read(&self) -> Option<bool> {
        if !self.serving.load(Ordering::Acquire)
            || *self.mobile.live_generation.borrow() != self.generation
        {
            return None;
        }
        self.mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|live| Arc::ptr_eq(&live.serving, &self.serving))
            .map(|live| live.grants_read)
    }
}

impl ServerCallbacks for CallbackBridge {
    fn on_log(&self, event: LogEvent) {
        self.callbacks.on_log(BunkerLogEvent {
            app: event.app,
            action: event.action,
            success: event.success,
            detail: event.detail,
        });
    }

    fn request_approval(&self, request: ApprovalRequest) -> ApprovalResult {
        let request = BunkerApprovalRequest {
            app_pubkey: request.app_pubkey.to_hex(),
            app_name: request.app_name,
            method: request.method,
            event_kind: request.event_kind.map(|k| k.as_u16() as u32),
            event_content: request.event_content,
            requested_permissions: request.requested_permissions,
            http_auth: request.http_auth.map(|d| BunkerHttpAuthDetails {
                url: d.url,
                method: d.method,
            }),
        };
        // A synchronous foreign call cannot be interrupted, so the wait is
        // bounded by making it somebody else's thread and timing out the
        // answer. The thread outlives the timeout: it stays parked in the
        // platform prompt until that returns, and its answer is dropped. That
        // is the cost of bounding a call that offers no cancellation, and it is
        // preferable to the alternative, where one unanswered prompt holds the
        // handler forever.
        //
        // Kept for the log, because the request itself moves onto the thread
        // and a refusal that does not say which app it refused is not much use
        // when reading one back. The name is left out deliberately: it is
        // remote-derived and unbounded, where the pubkey and method are
        // neither.
        let asked_by = request.app_pubkey.clone();
        let asked_for = request.method.clone();

        // Nobody is asked for a server that could not act on the answer.
        if !self.is_live_engine() {
            tracing::warn!(
                "Refusing {asked_for} from {asked_by} without asking: this server no longer serves"
            );
            return Self::refused();
        }

        // A slot is taken before the thread exists, and released by the guard
        // when the platform finally answers, so the count tracks threads still
        // parked rather than requests still being waited on.
        let slot = match OutstandingApproval::take(&self.outstanding) {
            Some(slot) => slot,
            None => {
                tracing::warn!(
                    "Refusing {asked_for} from {asked_by} without asking: \
                     {MAX_OUTSTANDING_APPROVALS} earlier prompts have not come back"
                );
                return Self::refused();
            }
        };

        let (tx, rx) = std::sync::mpsc::channel();
        let callbacks = Arc::clone(&self.callbacks);
        // Named, and a failure to spawn is a refusal rather than a panic.
        // `std::thread::spawn` panics when the OS refuses the thread, and that
        // panic unwinds through the handler and out of the notification loop,
        // which stops the bunker while its status still reads running.
        if let Err(e) = std::thread::Builder::new()
            .name("nip46-approval".into())
            .spawn(move || {
                // Dropped when the platform returns, however it returns, so a
                // callback that panics releases its slot too.
                let _slot = slot;
                // Ignored deliberately: a send fails only once the timeout
                // below has already answered for this request and dropped the
                // receiver.
                let _ = tx.send(callbacks.request_approval(request));
            })
        {
            tracing::error!("Refusing {asked_for} from {asked_by}, no thread to ask on: {e}");
            return Self::refused();
        }

        // Hand this worker's core off for the wait, as the FROST approval path
        // does in `lib.rs`. Queued tasks on the worker are stealable either
        // way; what `block_in_place` adds is moving the one task in the LIFO
        // slot back to the run queue and sending the core to another thread, so
        // the worker's work keeps draining instead of waiting out the prompt.
        // Later requests that need a prompt wait behind this one regardless,
        // since the handler opens one prompt at a time. What the timeout
        // changes is that the wait is now bounded.
        //
        // It also leaves the runtime for the duration of the wait, so a foreign
        // callback that re-enters an exported method built on
        // `runtime.block_on` stops panicking and can deadlock instead if it
        // waits on this runtime. Nothing in keep-android does that today.
        //
        // The gate reads the flavor rather than just `try_current`, because
        // `block_in_place` panics on a current-thread runtime where
        // `try_current` succeeds. It is still narrower than tokio's real
        // precondition, which also forbids a `LocalSet` on a multi-thread
        // runtime; nothing in-tree uses one.
        let blocking = matches!(
            tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
            Ok(tokio::runtime::RuntimeFlavor::MultiThread)
        );
        let answered = if blocking {
            tokio::task::block_in_place(|| rx.recv_timeout(self.approval_timeout))
        } else {
            rx.recv_timeout(self.approval_timeout)
        };

        match answered {
            Ok(_) if !self.is_live_engine() => {
                tracing::warn!(
                    "Refusing {asked_for} from {asked_by}: the share changed while it was asked"
                );
                Self::refused()
            }
            Ok(result) => result.into(),
            // Denied, not retried. The operator did not answer, and the
            // request's own rate limiting decides whether the client gets
            // another prompt. The two errors are reported apart because they
            // are different events: one is nobody answering, the other is the
            // platform callback having panicked, which fails closed at once.
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                tracing::warn!(
                    "Refusing {asked_for} from {asked_by}: no answer within {}s",
                    self.approval_timeout.as_secs()
                );
                Self::refused()
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                tracing::error!("Refusing {asked_for} from {asked_by}: the prompt did not return");
                Self::refused()
            }
        }
    }

    fn on_connect(
        &self,
        pubkey: &str,
        name: &str,
        authorization: keep_nip46::types::ConnectAuthorization,
    ) {
        self.callbacks
            .on_connect(pubkey.to_string(), name.to_string(), authorization.into());
    }

    fn client_listing(&self) -> ClientListing {
        match listed_clients(&self.mobile, &self.group) {
            Ok(listed) => ClientListing::Listed(listed),
            Err(e) => {
                tracing::warn!(error = %e, "refusing connect: the authorized client list cannot be read");
                ClientListing::Unavailable
            }
        }
    }

    /// Writes nothing once this server is stopped or superseded, and then
    /// reports the grants as not saved, so a stale snapshot never replaces
    /// the live engine's and no revoked grant comes back.
    fn persist_permissions(&self, grants: Vec<keep_core::relay::StoredBunkerPermission>) -> bool {
        let skipped = std::cell::Cell::new(false);
        let live = || {
            let live = self.saves_grants();
            skipped.set(!live);
            live
        };
        let saved: HashSet<PublicKey> = grants
            .iter()
            .filter_map(|grant| PublicKey::from_hex(&grant.pubkey_hex).ok())
            .collect();
        if let Err(e) =
            self.mobile
                .persist_bunker_permissions(&self.group, grants, &self.grant_scope, live)
        {
            tracing::warn!("failed to persist bunker permissions: {e}");
            return false;
        }
        if skipped.get() {
            return false;
        }
        // A mark left in place drops the grants of the clients it names at
        // the next start or takeover. One whose marks cannot be read may.
        match clear_pending_revokes(&self.mobile, &self.group, &saved, live) {
            Ok(uncovered) => uncovered,
            Err(e) => {
                tracing::warn!("failed to clear finished revokes: {e}");
                false
            }
        }
    }

    /// Spends `used` on `client` and saves its pairing as one commit, under
    /// the bunker config lock then the relay config lock, which a publish
    /// holds while it reads the secret, listing and grants, so it sees all
    /// of the pairing or none of it. Refused, writing nothing and spending
    /// nothing, once this server no longer saves grants or serves the
    /// active account, once the record no longer holds `used`, when
    /// `grants` lack `client`'s, when listing `client` would take the list
    /// past the cap, while a revoke of every client is unfinished and
    /// `grants` hold another's, or while an accept or rollback of `client`
    /// in this process owns its listing. An abandoned accept's listing is
    /// taken over: its unsettled mark and relays are dropped in the
    /// commit's write and its rollback let go of, so no rollback undoes
    /// this pairing.
    ///
    /// The grants are written first and the secret and listing last, in one
    /// bunker record write, so a commit cut short leaves the secret unspent
    /// and the client unlisted, and the next start prunes the grant. A
    /// client already listed is unlisted in a write before the grants, so a
    /// start after a crash between the two never serves the new grant while
    /// the secret is unspent. Only `client`'s revoke mark is cleared, and a
    /// revoke of every client only when `grants` hold no other client's.
    ///
    /// `revoke_client` and `revoke_all_clients` stop the engine and move the
    /// live generation before they write, so a pairing they overtake is
    /// refused here, and one written first is unlisted by them. A revoke a
    /// start still owes is applied by that start before it publishes, with
    /// no move of the generation, while an engine published earlier may
    /// still serve. That revoke drops the client from the engine before it
    /// writes and renews the stored secret, so a pairing it overtakes finds
    /// the record no longer holding `used`, and one written first is
    /// unlisted by it.
    fn commit_pairing(
        &self,
        client: &PublicKey,
        used: &str,
        fresh: &str,
        grants: Vec<keep_core::relay::StoredBunkerPermission>,
    ) -> PairingCommit {
        let changed = |msg: &str| KeepMobileError::InvalidInput { msg: msg.into() };
        let is_client = |c: &String| PublicKey::parse(c).ok() == Some(*client);
        let mut told = None;
        let committed = with_bunker_config(&self.mobile, &self.group, |stored| {
            let _relays = self
                .mobile
                .relay_config_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.live_grants_read() == Some(false) && self.first_unread_refusal() {
                told = Some(PAIRING_REFUSED_GRANTS_UNREAD);
            }
            if !self.saves_grants()
                || self.mobile.active_bunker_group()?.as_deref() != Some(&self.group)
                || stored.connect_secret.as_deref() != Some(used)
            {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
            let others = grants
                .iter()
                .filter(|grant| !is_client(&grant.pubkey_hex))
                .count();
            if others == grants.len() {
                return Err(changed("the client's grant is not in the snapshot"));
            }
            if stored.pending_revoke_all && others > 0 {
                return Err(changed("a revoke of every client is unfinished"));
            }
            let clients = distinct_clients(&stored.authorized_clients);
            let listed = clients.iter().any(is_client);
            let max = keep_nip46::PermissionManager::MAX_CONNECTED_APPS;
            if !listed && clients.len() >= max {
                return Err(KeepMobileError::TooManyAuthorizedClients {
                    max: u32::try_from(max).unwrap_or(u32::MAX),
                });
            }
            let mut listings = self
                .mobile
                .nostrconnect_listings
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let key = (self.group.clone(), *client);
            if listings
                .get(&key)
                .is_some_and(|l| l.state != ListingState::Unfinished)
            {
                return Err(changed("an accept of the client is in flight"));
            }
            let record = crate::bunker_config_key(&self.group);
            let persist = |stored: &crate::persistence::StoredBunkerConfig| {
                crate::persistence::persist_bunker_config(&self.mobile.storage, &record, stored)
            };
            let mut clients = clients;
            clients.retain(|c| !is_client(c));
            if listed {
                let _listed = std::mem::replace(&mut stored.authorized_clients, clients.clone());
                stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
                if let Err(e) = persist(stored) {
                    // It may have landed all the same.
                    told = Some(UNLISTED_BY_UNFINISHED_PAIRING);
                    return Err(e);
                }
            }
            // The record as it stands before the pairing: the secret unspent
            // and the client unlisted. Written back if the pairing's record
            // write fails, since a write that reports failure may still be
            // what this process reads, and the engine keeps the old secret.
            let before = Zeroizing::new(serde_json::to_vec(&*stored).map_err(|e| {
                KeepMobileError::StorageError {
                    msg: format!("failed to serialize bunker config: {e}"),
                }
            })?);
            // Once a listed client is unlisted above, a write below that
            // fails leaves it so. A grant write that reports failure may
            // still have landed, and listing the client again would then
            // serve that grant while the secret is unspent.
            let finished = (|| {
                self.mobile.persist_bunker_permissions_locked(
                    &self.group,
                    grants,
                    &self.grant_scope,
                )?;
                clients.push(client.to_hex());
                stored.authorized_clients = clients;
                stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
                stored.note_listed(client, || fallback_client_name(client));
                stored.unsettled_nostrconnect.retain(|c| !is_client(c));
                stored.nostrconnect_relays.retain(|c, _| !is_client(c));
                stored.pending_revokes.retain(|c| !is_client(c));
                stored.pending_revoke_all = false;
                if let Some(old) = stored.connect_secret.as_mut() {
                    old.zeroize();
                }
                stored.connect_secret = Some(fresh.to_owned());
                // Committed only on a write that reports success, tried
                // once more after one that does not.
                let Err(first) = persist(stored) else {
                    return Ok(());
                };
                tracing::warn!(error = %first, "the pairing's record write failed; writing it again");
                let Err(e) = persist(stored) else {
                    return Ok(());
                };
                match serde_json::from_slice::<crate::persistence::StoredBunkerConfig>(&before) {
                    Ok(mut previous) => {
                        if let Err(e) = persist(&previous) {
                            tracing::warn!(error = %e, "the record from before a failed pairing could not be written back");
                        }
                        if let Some(secret) = previous.connect_secret.as_mut() {
                            secret.zeroize();
                        }
                        if let Some(secret) = previous.transport_secret.as_mut() {
                            secret.zeroize();
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "the record from before a failed pairing could not be read back");
                    }
                }
                Err(e)
            })();
            if let Err(e) = finished {
                if listed {
                    tracing::warn!(
                        client = %client.to_hex(),
                        "a listed client was unlisted by a pairing on the connect secret that did not finish; it pairs again on the same URL"
                    );
                    told = Some(UNLISTED_BY_UNFINISHED_PAIRING);
                }
                return Err(e);
            }
            listings.remove(&key);
            Ok(())
        });
        let committed = match committed {
            Ok(()) => PairingCommit::Saved,
            Err(e) => {
                tracing::warn!(error = %e, "refusing connect: the pairing on the connect secret was not committed");
                PairingCommit::Refused
            }
        };
        if let Some(action) = told.filter(|_| committed == PairingCommit::Refused) {
            // Off this thread, which holds the engine's permission table, so
            // a platform callback that calls back in cannot deadlock on it.
            let callbacks = Arc::clone(&self.callbacks);
            let event = BunkerLogEvent {
                app: client.to_hex(),
                action: action.into(),
                success: false,
                detail: Some(match action {
                    PAIRING_REFUSED_GRANTS_UNREAD => "Refused pairing on the connect secret: the stored grants could not be read when the bunker started. Restart the bunker.".into(),
                    _ => "Taken off the authorized clients by a pairing on the connect secret that did not finish. It pairs again with the same bunker URL.".into(),
                }),
            };
            self.mobile
                .runtime
                .spawn_blocking(move || callbacks.on_log(event));
        }
        committed
    }
}

/// How `stop_bunker` and a start meet, kept under one lock: a stop either
/// signals a published server or, when a start is still in flight, leaves a
/// request that start honors instead of publishing.
#[derive(Default)]
struct Lifecycle {
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    /// From claiming the status, before the start waits on the start lock, to
    /// publishing or failing.
    starting: bool,
    stop_requested: bool,
}

#[derive(Clone)]
struct PublishedUrl {
    url: String,
    /// The engine serving `url`, whose connect secret replaces the one `url`
    /// was made with once an app uses that up.
    handler: std::sync::Weak<SignerHandler>,
    /// The connect secret `url` was made with.
    secret: Option<Zeroizing<String>>,
    group: String,
    generation: u64,
    serving: Arc<AtomicBool>,
}

#[derive(uniffi::Object)]
pub struct BunkerHandler {
    mobile: Arc<KeepMobile>,
    status: Arc<AtomicU8>,
    /// The URL of the server last started here, with its account,
    /// generation and `serving` flag.
    bunker_url: std::sync::Mutex<Option<PublishedUrl>>,
    lifecycle: std::sync::Mutex<Lifecycle>,
    /// The `serving` flag of the server last started, which `stop_bunker`
    /// clears.
    serving: std::sync::Mutex<Arc<AtomicBool>>,
    /// The relay pool of the server last started and what an accept checks
    /// it is still live by, while that server runs.
    relays: LiveRelaysSlot,
}

impl Drop for BunkerHandler {
    // Dropping the handler drops the shutdown sender, which stops its server,
    // but an approval still open there could persist before it does.
    fn drop(&mut self) {
        self.serving
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .store(false, Ordering::Release);
    }
}

impl BunkerHandler {
    fn set_status(&self, status: u8) {
        self.status.store(status, Ordering::Release);
    }

    fn load_status(&self) -> u8 {
        self.status.load(Ordering::Acquire)
    }

    fn lifecycle(&self) -> std::sync::MutexGuard<'_, Lifecycle> {
        self.lifecycle.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stop any running bunker, whichever handler started it: `stop_bunker`
    /// reaches only one this handler started, so the generation moves too.
    fn stop_serving(&self) {
        self.stop_bunker();
        self.mobile
            .live_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Persist a fresh connect secret, and a fresh transport secret too when
    /// `transport`, with `change` applied to the rest of the record. Callers
    /// hold the start lock and have stopped the bunker. Refused with
    /// `BunkerConfigChanged`, writing nothing, once `group` is no longer the
    /// active account, checked under the config lock a share delete erases
    /// under.
    fn rewrite_bunker_config(
        &self,
        group: &str,
        transport: bool,
        change: impl FnOnce(&mut crate::persistence::StoredBunkerConfig),
    ) -> Result<(), KeepMobileError> {
        self.with_bunker_config(group, |stored| {
            if self.mobile.active_bunker_group()?.as_deref() != Some(group) {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
            renew_bunker_secrets(stored, transport)?;
            change(stored);
            crate::persistence::persist_bunker_config(
                &self.mobile.storage,
                &crate::bunker_config_key(group),
                stored,
            )
        })
    }

    fn with_bunker_config<T>(
        &self,
        group: &str,
        f: impl FnOnce(&mut crate::persistence::StoredBunkerConfig) -> Result<T, KeepMobileError>,
    ) -> Result<T, KeepMobileError> {
        with_bunker_config(&self.mobile, group, f)
    }

    /// Drops the persisted grants of every client a revoke left pending, then
    /// clears the marks it settled. The marks are read, the grants dropped
    /// and the marks cleared in one section under both config locks, so a
    /// pairing, which writes its grant and listing and clears the marks
    /// under the same two, lands wholly before or after it and its grant is
    /// not dropped by marks it already cleared.
    fn finish_pending_revokes(&self, group: &str) -> Result<(), KeepMobileError> {
        self.with_bunker_config(group, |stored| {
            let all = stored.pending_revoke_all;
            if !all && stored.pending_revokes.is_empty() {
                return Ok(());
            }
            let _relays = self
                .mobile
                .relay_config_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Written by `revoke_client` from a parsed key; one that does not
            // parse names no grant.
            let clients: HashSet<PublicKey> = stored
                .pending_revokes
                .iter()
                .filter_map(|c| PublicKey::from_hex(c).ok())
                .collect();
            self.mobile.retain_bunker_permissions_locked(group, |pk| {
                !all && pk.is_none_or(|pk| !clients.contains(pk))
            })?;
            stored.pending_revoke_all = false;
            stored.pending_revokes.clear();
            crate::persistence::persist_bunker_config(
                &self.mobile.storage,
                &crate::bunker_config_key(group),
                stored,
            )
        })
    }

    /// The persisted grants a start restores, less those of any client a
    /// revoke left pending, `authorized_clients` does not list, or an accept
    /// not in flight here left unsettled. Those revokes and rollbacks are
    /// finished first where they can be. Where a revoke cannot be, the
    /// grants stay on disk but are not served, and the engine's next persist
    /// replaces them and clears the marks. The grants of unlisted clients are
    /// dropped from disk too, so listing such a client again does not bring
    /// them back.
    fn grants_to_restore(
        &self,
        group: &str,
        scope: &str,
    ) -> Result<Vec<PreGrantedApp>, KeepMobileError> {
        if let Err(e) = self.finish_pending_revokes(group) {
            tracing::warn!(error = %e, "revoked clients' grants are still stored; not restoring them");
        }
        if let Err(e) = self.finish_unsettled(group, None) {
            tracing::warn!(error = %e, "failed nostrconnect accepts are not rolled back yet; not restoring their clients");
        }
        // The revoke marks, the listing the prune keeps by and the grants it
        // prunes are read in one section under both config locks, so a
        // pairing, which writes its grant and listing and clears the marks
        // under the same two, lands wholly before or after it.
        let restored = self.with_bunker_config(group, |stored| {
            let _relays = self
                .mobile
                .relay_config_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if stored.pending_revoke_all {
                return Ok(None);
            }
            let listed = listed_in(stored);
            if let Err(e) = self
                .mobile
                .retain_bunker_permissions_locked(group, |pk| pk.is_some_and(|pk| listed.contains(pk)))
            {
                tracing::warn!(error = %e, "unlisted clients' grants are still stored; not restoring them");
            }
            let unsettled = stored
                .unsettled_nostrconnect
                .iter()
                .filter_map(|c| PublicKey::from_hex(c).ok())
                .collect();
            Ok(Some((
                listed,
                stored.pending_revokes.clone(),
                unsettled,
                self.mobile.load_bunker_permissions(group, scope),
            )))
        })?;
        let Some((listed, clients, unsettled, stored)) = restored else {
            return Ok(Vec::new());
        };
        Ok(self.servable(group, stored, &listed, &clients, unsettled))
    }

    /// The grants a publish hands its engine: those `stored` and the relay
    /// config hold, filtered as [`Self::grants_to_restore`] filters them.
    /// Read from records the caller holds both config locks over, so it
    /// writes nothing and a load error is returned.
    fn grants_to_publish(
        &self,
        group: &str,
        stored: Option<&crate::persistence::StoredBunkerConfig>,
        scope: &str,
    ) -> Result<Vec<PreGrantedApp>, KeepMobileError> {
        let Some(stored) = stored.filter(|stored| !stored.pending_revoke_all) else {
            return Ok(Vec::new());
        };
        let unsettled = stored
            .unsettled_nostrconnect
            .iter()
            .filter_map(|c| PublicKey::from_hex(c).ok())
            .collect();
        Ok(self.servable(
            group,
            self.mobile.try_load_bunker_permissions(group, scope)?,
            &listed_in(stored),
            &stored.pending_revokes,
            unsettled,
        ))
    }

    /// The grants of `stored` whose client is listed, not pending a revoke,
    /// and not left unsettled by an accept that is not in flight here.
    fn servable(
        &self,
        group: &str,
        stored: Vec<keep_core::relay::StoredBunkerPermission>,
        listed: &HashSet<PublicKey>,
        revoked: &[String],
        unsettled: HashSet<PublicKey>,
    ) -> Vec<PreGrantedApp> {
        let revoked: HashSet<PublicKey> = revoked
            .iter()
            .filter_map(|c| PublicKey::from_hex(c).ok())
            .collect();
        let unsettled: HashSet<PublicKey> = unsettled
            .into_iter()
            .filter(|c| !self.accepting(group, c))
            .collect();
        stored
            .iter()
            .filter(|grant| {
                PublicKey::from_hex(&grant.pubkey_hex).is_ok_and(|pk| {
                    listed.contains(&pk) && !revoked.contains(&pk) && !unsettled.contains(&pk)
                })
            })
            .filter_map(PreGrantedApp::from_stored)
            .collect()
    }

    /// Records a revoke: a new connect secret and the pending mark `change`
    /// sets, written together, then the grants dropped. Once that write
    /// lands the revoke holds, since a start never serves a pending client's
    /// grants, so a failure dropping them is logged rather than returned. If
    /// the write fails the grants are still dropped where they can be, and
    /// its error returned.
    fn record_revoke(
        &self,
        group: &str,
        change: impl FnOnce(&mut crate::persistence::StoredBunkerConfig),
        forget: Option<&PublicKey>,
    ) -> Result<(), KeepMobileError> {
        if let Err(e) = self.rewrite_bunker_config(group, false, change) {
            if matches!(e, KeepMobileError::BunkerConfigChanged) {
                return Err(e);
            }
            if let Err(forget_err) = self.mobile.forget_bunker_permissions(group, forget) {
                tracing::warn!(error = %forget_err, "could not drop revoked grants either");
            }
            return Err(e);
        }
        if let Err(e) = self.finish_pending_revokes(group) {
            tracing::warn!(error = %e, "revoked grants are still stored; a start will not restore them");
        }
        Ok(())
    }

    /// `revoke_client` and `revoke_all_clients` for `targets` on `group`:
    /// recorded as owed first, then revoked with the bunker stopped, and left
    /// owed unless the revoke lands. A revoke that fails rotates the
    /// credentials where it can.
    fn revoke_recorded(&self, group: &str, targets: RevokeTargets) -> Result<(), KeepMobileError> {
        let (generation, saved) = self.mobile.write_revoke_ahead(group, &targets);
        let result = {
            // A start between reading the persisted grants and publishing its
            // handler would restore what this removes, unseen by either step.
            let _start_guard = self.start_guard();
            let active = self.mobile.require_bunker_group(Some(group));
            // Stopped first, so no error below leaves the old secret serving,
            // and an engine of `group` still live when the account check
            // fails serves no client this revoke names before the next start
            // applies it.
            if active.is_ok() || self.serving_engine(group).is_some() {
                self.stop_serving();
            }
            active.and_then(|_| {
                let revoked = self
                    .mobile
                    .runtime
                    .block_on(self.revoke_now(group, &targets));
                if let Err(e) = &revoked {
                    tracing::warn!(error = %e, "a revoke failed, so the bunker credentials are rotated");
                    // Unlisted in the same write, so no revoked client
                    // is readmitted without the new secret.
                    if let Err(e) = self.rewrite_bunker_config(group, true, |stored| {
                        unlist_targets(stored, &targets)
                    }) {
                        tracing::warn!(error = %e, "the bunker credentials could not be rotated after a failed revoke");
                    }
                }
                revoked
            })
        };
        self.mobile
            .settle_revoke_ahead(group, &targets, generation, saved, result.is_ok());
        result
    }

    /// Revokes `targets` on `group` in the engine last started for it and in
    /// storage. Callers hold the start lock with the bunker stopped, or are
    /// the start itself.
    async fn revoke_now(
        &self,
        group: &str,
        targets: &RevokeTargets,
    ) -> Result<(), KeepMobileError> {
        let clients = match targets {
            RevokeTargets::All => {
                if let Some(handler) = self.live_handler(group) {
                    handler.revoke_all_clients().await;
                }
                self.record_revoke(group, clear_all_clients, None)?;
                self.nostrconnect_listings()
                    .retain(|(listed_under, _), _| listed_under != group);
                return Ok(());
            }
            RevokeTargets::Clients(clients) => clients,
        };
        for client in clients {
            let pubkey =
                PublicKey::from_hex(client).map_err(|_| KeepMobileError::InvalidInput {
                    msg: "Invalid client pubkey hex".into(),
                })?;
            if let Some(handler) = self.live_handler(group) {
                handler.revoke_client(&pubkey).await;
            }
            self.record_revoke(
                group,
                |stored| unlist_client(stored, &pubkey),
                Some(&pubkey),
            )?;
            // Unlisted now, so an accept rolling back has no listing of its own.
            self.nostrconnect_listings()
                .remove(&(group.to_owned(), pubkey));
        }
        Ok(())
    }

    /// Before a start serves `group`, revokes what it is owed. When that
    /// fails, the transport key and connect secret are rotated and every
    /// client revoked instead, and the clients that cut off are added to
    /// `cut_off`. What was owed is cleared once either lands, unless another
    /// revoke was recorded meanwhile. An error, which fails the start, when
    /// the record cannot be read or neither lands. Callers hold the start
    /// lock.
    async fn apply_owed_revokes(
        &self,
        group: &str,
        cut_off: &mut Vec<String>,
    ) -> Result<(), KeepMobileError> {
        let (owed, generation) = self.mobile.owed_revokes(group)?;
        let Some(owed) = owed else {
            return Ok(());
        };
        if let Err(e) = self.revoke_now(group, &owed).await {
            tracing::warn!(error = %e, "a revoke still owed failed again, so the bunker credentials are rotated and every client revoked");
            let mut listed = Vec::new();
            if let Some(handler) = self.live_handler(group) {
                handler.revoke_all_clients().await;
            }
            self.rewrite_bunker_config(group, true, |stored| {
                listed = stored
                    .authorized_clients
                    .iter()
                    .filter_map(|c| PublicKey::parse(c).ok())
                    .map(|c| c.to_hex())
                    .collect();
                clear_all_clients(stored);
            })?;
            if let Err(e) = self.finish_pending_revokes(group) {
                tracing::warn!(error = %e, "revoked grants are still stored; a start will not restore them");
            }
            self.nostrconnect_listings()
                .retain(|(listed_under, _), _| listed_under != group);
            if let RevokeTargets::Clients(revoked) = &owed {
                listed.retain(|c| !revoked.contains(c));
            }
            listed.sort();
            listed.dedup();
            cut_off.extend(listed);
        }
        if !self.mobile.clear_owed_revokes(group, generation)? {
            tracing::info!("a revoke recorded during this start is left for its own call");
        }
        Ok(())
    }

    /// See `KeepMobile::bunker_start_lock`. It guards no data, so a panic
    /// while it was held leaves nothing to repair.
    fn start_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.mobile
            .bunker_start_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Publish a started server, making its engine the one revokes reach and
    /// its `serving` flag the one `stop_bunker` clears, unless a stop came while
    /// it was starting. The engine it replaces, through any handler, stops
    /// serving and may no longer spend the secret or save grants, and this
    /// one takes the stored connect secret should that engine have spent the
    /// one this was built with. `account`, the group a start serves, is refused with
    /// `BunkerConfigChanged` once it is no longer the active one, and with
    /// `BunkerTurnedOff` once its bunker is turned off. When it is not
    /// published, the caller stops the server, and the engine it would have
    /// replaced keeps serving. Returns the grants stored under `scope` as of
    /// the swap, which the caller gives the engine before it serves: from
    /// the swap on the engine it replaced saves none, so they are current.
    #[allow(clippy::too_many_arguments)]
    fn publish_server(
        &self,
        url: String,
        handler: &Arc<SignerHandler>,
        serving: Arc<AtomicBool>,
        generation: u64,
        group: &str,
        tx: tokio::sync::oneshot::Sender<()>,
        account: Option<&str>,
        scope: &str,
    ) -> Result<Vec<PreGrantedApp>, KeepMobileError> {
        let mut lifecycle = self.lifecycle();
        lifecycle.starting = false;
        if std::mem::take(&mut lifecycle.stop_requested) {
            return Err(KeepMobileError::BunkerStoppedWhileStarting);
        }
        if let Some(account) = account {
            if self.mobile.active_bunker_group()?.as_deref() != Some(account) {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
        }
        // Read directly, since the start's check already ran the move, so
        // nothing is written under the lifecycle lock. Lock order lifecycle
        // -> bunker_config_lock: nothing takes the lifecycle lock while
        // holding the config lock.
        let bunker = self
            .mobile
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut stored = crate::persistence::load_bunker_config(
            &self.mobile.storage,
            &crate::bunker_config_key(account.unwrap_or(group)),
        )?;
        if let Some(secret) = stored.as_mut().and_then(|s| s.transport_secret.as_mut()) {
            secret.zeroize();
        }
        let enabled = stored.as_ref().is_some_and(|stored| stored.enabled);
        let stored_secret = stored
            .as_mut()
            .and_then(|stored| stored.connect_secret.take().map(Zeroizing::new));
        // Read again here, so a turn-off saved while this started is not
        // published past.
        if account.is_some() && !enabled {
            return Err(KeepMobileError::BunkerTurnedOff);
        }
        // Swapped holding both locks the writes check it under, the config
        // lock a secret spend takes and the relay config lock a grant write
        // takes, so a write of the engine this replaces lands before the
        // swap or is refused after it. Lock order bunker_config_lock ->
        // relay_config_lock, as everywhere: nothing takes the config lock
        // while holding the relay config lock.
        let relays = self
            .mobile
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Read before the swap, so a read that fails leaves the engine this
        // would replace serving. With none serving the account, a start
        // whose grants cannot be loaded serves none and saves none instead.
        let incumbent = self
            .mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|live| {
                live.group == group
                    && live.serving.load(Ordering::Acquire)
                    && !Arc::ptr_eq(&live.serving, &serving)
            });
        let (grants, grants_read) = match self.grants_to_publish(group, stored.as_ref(), scope) {
            Ok(grants) => (grants, true),
            Err(e) if !incumbent => {
                tracing::warn!(error = %e, "the stored grants cannot be read, so this bunker starts with none and saves none");
                (Vec::new(), false)
            }
            Err(e) => return Err(e),
        };
        let superseded = self
            .mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(LiveBunker {
                handler: Arc::downgrade(handler),
                serving: Arc::clone(&serving),
                generation,
                group: group.to_owned(),
                stop: Arc::new(tokio::sync::Notify::new()),
                grants_read,
                told_grants_unread: false,
            });
        drop(relays);
        drop(bunker);
        // Its server stops too, so it answers no request it could no longer
        // record, whichever handler started it.
        if let Some(superseded) = superseded.filter(|old| !Arc::ptr_eq(&old.serving, &serving)) {
            superseded.serving.store(false, Ordering::Release);
            superseded.stop.notify_one();
        }
        let built_with = handler.connect_secret();
        // An engine still serving before this one was published may have
        // spent the secret this one was built with, so the stored one is
        // taken, and the URL gives that out.
        if let (Some(stored), Some(built)) = (&stored_secret, &built_with) {
            if stored.as_str() != built.as_str() {
                handler.adopt_connect_secret(stored);
            }
        }
        *self.bunker_url.lock().unwrap_or_else(|e| e.into_inner()) = Some(PublishedUrl {
            url,
            handler: Arc::downgrade(handler),
            secret: built_with,
            group: group.to_owned(),
            generation,
            serving: Arc::clone(&serving),
        });
        *self.serving.lock().unwrap_or_else(|e| e.into_inner()) = serving;
        lifecycle.shutdown_tx = Some(tx);
        Ok(grants)
    }

    /// Run a published server. RUNNING is stored before its task is spawned,
    /// so it is what a caller reads once `start_bunker` returns, and the task
    /// can only replace it with the state the server ends in.
    fn serve(
        &self,
        server: Server,
        shutdown_rx: tokio::sync::oneshot::Receiver<()>,
        invalidated: tokio::sync::watch::Receiver<u64>,
        serving: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        // A server replaced before it runs is stopped at once.
        let stop = self
            .mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|live| Arc::ptr_eq(&live.serving, &serving))
            .map(|live| Arc::clone(&live.stop))
            .unwrap_or_else(|| {
                let stop = Arc::new(tokio::sync::Notify::new());
                stop.notify_one();
                stop
            });
        self.set_status(STATUS_RUNNING);
        self.mobile.runtime.spawn(run_server(
            server,
            shutdown_rx,
            stop,
            invalidated,
            Arc::clone(&self.status),
            serving,
            Arc::clone(&self.relays),
        ))
    }

    /// Makes a published server the one a `nostrconnect://` accept joins
    /// clients to, until it stops.
    #[allow(clippy::too_many_arguments)]
    fn publish_relays(
        &self,
        server: &Server,
        proxy: Option<std::net::SocketAddr>,
        stored_proxy: bool,
        generation: u64,
        serving: &Arc<AtomicBool>,
        grant_scope: &str,
        group: &str,
    ) {
        *self.relays.lock().unwrap_or_else(|e| e.into_inner()) = Some(LiveRelays {
            relays: server.relays(),
            handler: Arc::downgrade(&server.handler()),
            proxy,
            stored_proxy,
            generation,
            serving: Arc::clone(serving),
            grant_scope: grant_scope.to_owned(),
            group: group.to_owned(),
        });
    }

    /// The server last published here, whether or not it still serves.
    fn published_relays(&self) -> Option<LiveRelays> {
        self.relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The active account's group for a read, refused with
    /// `BunkerConfigChanged` when `expected` names another.
    fn read_group(&self, expected: Option<&str>) -> Result<Option<String>, KeepMobileError> {
        let group = self.mobile.active_bunker_group()?;
        if let Some(expected) = expected {
            if group.as_deref() != Some(expected.to_ascii_lowercase().as_str()) {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
        }
        Ok(group)
    }

    /// The engine of the bunker last started for `group`, through any
    /// handler.
    fn live_handler(&self, group: &str) -> Option<Arc<SignerHandler>> {
        self.mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|live| live.group == group)
            .and_then(|live| live.handler.upgrade())
    }

    /// The engine of the bunker last started for `group` through any
    /// handler, while it still serves: not stopped, and not replaced by a
    /// revoke, rotation or teardown. An engine kept alive past its stop does
    /// not count.
    fn serving_engine(&self, group: &str) -> Option<Arc<SignerHandler>> {
        self.mobile
            .live_bunker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|live| {
                live.group == group
                    && live.serving.load(Ordering::Acquire)
                    && *self.mobile.live_generation.borrow() == live.generation
            })
            .and_then(|live| live.handler.upgrade())
    }

    /// The server last started, while it is still the one serving.
    fn live_relays(&self) -> Result<LiveRelays, KeepMobileError> {
        let live = self
            .relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or(KeepMobileError::BunkerNotRunning)?;
        self.still_live(&live)?;
        Ok(live)
    }

    /// Whether `live` still serves: still published here, not stopped, not
    /// replaced by a revoke, rotation or teardown from any handler, and, when
    /// it read the proxy from storage, with the stored proxy still the one it
    /// dials through.
    fn still_live(&self, live: &LiveRelays) -> Result<(), KeepMobileError> {
        let published = self
            .relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(&current.serving, &live.serving));
        let serving = published
            && live.serving.load(Ordering::Acquire)
            && *self.mobile.live_generation.borrow() == live.generation
            && self.load_status() == STATUS_RUNNING;
        let proxy_current =
            !live.stored_proxy || self.mobile.configured_proxy().ok() == Some(live.proxy);
        if serving && proxy_current {
            Ok(())
        } else {
            Err(KeepMobileError::BunkerNotRunning)
        }
    }

    /// Refuses a client that cannot be registered now: signing is disabled,
    /// it is already authorized, or the authorized list is full.
    fn refuse_to_register(
        &self,
        group: &str,
        handler: &SignerHandler,
        client: &PublicKey,
    ) -> Result<(), KeepMobileError> {
        if self.mobile.get_kill_switch().unwrap_or(true) {
            return Err(KeepMobileError::PolicyViolation {
                reason: "signing is disabled".into(),
            });
        }
        let listed = listed_clients(&self.mobile, group)?;
        if self.is_authorized(&listed, Some(handler), client) {
            return Err(KeepMobileError::AlreadyAuthorized);
        }
        let max = keep_nip46::PermissionManager::MAX_CONNECTED_APPS;
        if listed.len() >= max {
            return Err(KeepMobileError::TooManyAuthorizedClients {
                max: u32::try_from(max).unwrap_or(u32::MAX),
            });
        }
        Ok(())
    }

    /// Whether `client` is in `listed` or registered with `handler`.
    fn is_authorized(
        &self,
        listed: &HashSet<PublicKey>,
        handler: Option<&SignerHandler>,
        client: &PublicKey,
    ) -> bool {
        listed.contains(client)
            || handler.is_some_and(|handler| {
                self.mobile
                    .runtime
                    .block_on(handler.list_clients())
                    .iter()
                    .any(|app| app.pubkey == *client)
            })
    }

    /// Reads `group`'s client list from the stored config, which must be
    /// readable.
    fn client_config_snapshot(&self, group: &str) -> Result<ClientConfigSnapshot, KeepMobileError> {
        let group_bytes: Option<[u8; 32]> = hex::decode(group)
            .ok()
            .and_then(|bytes| bytes.try_into().ok());
        let parse_all = |clients: &[String]| -> HashSet<PublicKey> {
            clients
                .iter()
                .filter_map(|c| PublicKey::parse(c).ok())
                .collect()
        };
        self.with_bunker_config(group, |stored| {
            let transport = stored
                .transport_secret
                .as_deref()
                .and_then(decode_transport_secret);
            Ok(ClientConfigSnapshot {
                group: group.to_owned(),
                listed: parse_all(&stored.authorized_clients),
                unsettled: parse_all(&stored.unsettled_nostrconnect),
                pending_revokes: parse_all(&stored.pending_revokes),
                pending_revoke_all: stored.pending_revoke_all,
                relays: stored
                    .nostrconnect_relays
                    .iter()
                    .filter_map(|(c, r)| PublicKey::from_hex(c).ok().map(|c| (c, r.clone())))
                    .collect(),
                metadata: stored
                    .client_metadata
                    .iter()
                    .filter_map(|(c, m)| PublicKey::from_hex(c).ok().map(|c| (c, m.clone())))
                    .collect(),
                grant_scope: transport
                    .zip(group_bytes)
                    .and_then(|(transport, group)| grant_scope(&transport, &group).ok()),
            })
        })
    }

    /// The clients registered in the bunker serving `group`, whichever
    /// handler started it.
    fn serving_engine_clients(&self, group: &str) -> HashMap<PublicKey, keep_nip46::AppPermission> {
        self.serving_engine(group)
            .map(|engine| {
                self.mobile
                    .runtime
                    .block_on(engine.list_clients())
                    .into_iter()
                    .map(|app| (app.pubkey, app))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether `client`'s listing is unsettled with no accept here still in
    /// flight for it, which a start does not restore, as `grants_to_restore`
    /// decides.
    fn abandoned_listing(
        &self,
        group: &str,
        client: &PublicKey,
        unsettled: &HashSet<PublicKey>,
    ) -> bool {
        unsettled.contains(client) && !self.accepting(group, client)
    }

    /// Live needs the listing as well as the engine: a client the engine
    /// admitted that the app never listed is not authorized. Every client is
    /// unauthorized while a revoke of all of them is pending, as a start
    /// then restores none.
    fn client_state(
        &self,
        config: &ClientConfigSnapshot,
        engine: Option<&keep_nip46::AppPermission>,
        client: &PublicKey,
    ) -> BunkerClientState {
        if config.pending_revoke_all
            || config.pending_revokes.contains(client)
            || self.abandoned_listing(&config.group, client, &config.unsettled)
            || !config.listed.contains(client)
        {
            BunkerClientState::Unauthorized
        } else if engine.is_some_and(|app| !app.duration.is_expired(app.connected_at)) {
            BunkerClientState::Live
        } else {
            BunkerClientState::ListedNotLive
        }
    }

    /// Checks the client's relays' pins and joins those that pass, without
    /// the start lock, so a revoke is not held up by the dials. The probes run
    /// under `cert_pin_lock`, as a start's do, so a start that begins meanwhile
    /// waits for them while holding the start lock. Waiting for that lock
    /// counts against `deadline`, as the probes do.
    fn join_client_relays(
        &self,
        live: &LiveRelays,
        request: &NostrConnectRequest,
        deadline: std::time::Instant,
    ) -> Result<keep_nip46::JoinedRelays, KeepMobileError> {
        self.still_live(live)?;
        let verified = {
            // As a start holds it, so a pin learned here cannot race a
            // cert-pin call.
            let _cert_pins = lock_by(&self.mobile.cert_pin_lock, deadline)?;
            let verified = self.mobile.runtime.block_on(async {
                tokio::time::timeout(
                    time_left(deadline)?,
                    // Through a proxy a relay is admitted only after a probe
                    // saw its pin. The live socket and its reconnects enforce
                    // the pin in their own handshake either way.
                    async {
                        if live.proxy.is_some() {
                            self.mobile
                                .verify_and_confirm_pins(&request.relays, live.proxy)
                                .await
                        } else {
                            self.mobile
                                .verify_and_pin_relays(&request.relays, live.proxy)
                                .await
                        }
                    },
                )
                .await
                .map_err(|_| KeepMobileError::Timeout)?
            })?;
            self.trust_learned_pins(live, &verified)?;
            verified
        };
        self.still_live(live)?;
        let timeout = time_left(deadline)?.min(NOSTRCONNECT_RELAY_TIMEOUT);
        self.mobile
            .runtime
            .block_on(live.relays.join(&verified, live.proxy, timeout))
            .map_err(|e| {
                // A server stopped meanwhile shut its pool down under the join.
                self.still_live(live)
                    .err()
                    .unwrap_or(KeepMobileError::NetworkError { msg: e.to_string() })
            })
    }

    /// Adds the stored pins of `relays`' hosts to the set the bunker's live
    /// handshakes are checked against, which holds only the pins stored when
    /// it started. Without this a host first pinned by this accept would get
    /// standard certificate validation alone. Callers hold `cert_pin_lock`.
    fn trust_learned_pins(
        &self,
        live: &LiveRelays,
        relays: &[String],
    ) -> Result<(), KeepMobileError> {
        let Some(pinning) = live.relays.tls_pinning() else {
            return Ok(());
        };
        let stored = crate::persistence::load_cert_pins(&self.mobile.storage)?.unwrap_or_default();
        let pins = pinning.pins();
        let mut pins = pins.lock().unwrap_or_else(|e| e.into_inner());
        for host in relays.iter().filter_map(|relay| crate::relay_host(relay)) {
            if !pins.is_pinned(&host) {
                for hash in stored.get_pins(&host) {
                    pins.add_pin(host.clone(), *hash);
                }
            }
        }
        Ok(())
    }

    /// Registers and lists the client under the start lock, once `live` is
    /// seen to still serve there: a revoke either comes first, and this
    /// refuses, or after, and finds the client listed. Waiting for the lock
    /// counts against `deadline`. Returns the listing `unauthorize` rolls
    /// back.
    fn authorize_nostrconnect(
        &self,
        live: &LiveRelays,
        handler: &SignerHandler,
        request: &NostrConnectRequest,
        approved_perms: Option<&str>,
        joined: &mut keep_nip46::JoinedRelays,
        deadline: std::time::Instant,
    ) -> Result<u64, KeepMobileError> {
        let client = request.client_pubkey;
        let _start_guard = lock_by(&self.mobile.bunker_start_lock, deadline)?;
        self.still_live(live)?;
        self.finish_unsettled(&live.group, Some(&client))?;
        self.refuse_to_register(&live.group, handler, &client)?;
        self.mobile
            .runtime
            .block_on(handler.register_nostrconnect_client(
                client,
                nostrconnect_name(request),
                request.perms.as_deref(),
                approved_perms,
            ))?;
        live.relays.route(joined, client);
        match self.list_client(
            &live.group,
            live.generation,
            &client,
            joined.reached(),
            nostrconnect_name(request),
        ) {
            Ok(listing) => Ok(listing),
            Err(e) => {
                self.mobile.runtime.block_on(handler.revoke_client(&client));
                Err(e)
            }
        }
    }

    /// Lists `client` with the `relays` a start joins it on again, marked
    /// unsettled in the same write, and records the listing as this
    /// accept's. Callers hold the start lock. The list is checked for room
    /// again under the config lock, since a config save does not take the
    /// start lock, and so is the server's `generation`, which a share
    /// delete moves before it erases under that lock: a server torn down
    /// meanwhile writes and lists nothing, with `BunkerNotRunning`.
    fn list_client(
        &self,
        group: &str,
        generation: u64,
        client: &PublicKey,
        relays: Vec<String>,
        name: String,
    ) -> Result<u64, KeepMobileError> {
        self.with_bunker_config(group, |stored| {
            if *self.mobile.live_generation.borrow() != generation {
                return Err(KeepMobileError::BunkerNotRunning);
            }
            let max = keep_nip46::PermissionManager::MAX_CONNECTED_APPS;
            let mut clients = distinct_clients(&stored.authorized_clients);
            let before = clients.len();
            clients.retain(|c| PublicKey::parse(c).ok() != Some(*client));
            if clients.len() >= max {
                return Err(KeepMobileError::TooManyAuthorizedClients {
                    max: u32::try_from(max).unwrap_or(u32::MAX),
                });
            }
            if clients.len() == before {
                // Newly listed, so a grant stored for the client, as a
                // pairing refused after its grant was written leaves, is not
                // the one this accept saves, and is dropped first, as a
                // config save drops it.
                let _relays = self
                    .mobile
                    .relay_config_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                self.mobile
                    .retain_bunker_permissions_locked(group, |pk| pk != Some(client))?;
            }
            let hex = client.to_hex();
            if !stored.unsettled_nostrconnect.contains(&hex) {
                stored.unsettled_nostrconnect.push(hex.clone());
            }
            stored.nostrconnect_relays.insert(hex.clone(), relays);
            stored.note_listed(client, || name);
            clients.push(hex);
            stored.authorized_clients = clients;
            stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
            crate::persistence::persist_bunker_config(
                &self.mobile.storage,
                &crate::bunker_config_key(group),
                stored,
            )?;
            let id = NEXT_NOSTRCONNECT_LISTING.fetch_add(1, Ordering::Relaxed);
            self.nostrconnect_listings().insert(
                (group.to_owned(), *client),
                NostrconnectListing {
                    id,
                    state: ListingState::Accepting,
                },
            );
            Ok(id)
        })
    }

    fn nostrconnect_listings(&self) -> std::sync::MutexGuard<'_, NostrconnectListings> {
        self.mobile
            .nostrconnect_listings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Lets go of `listing` once its accept can no longer roll it back.
    fn settle_listing(&self, group: &str, client: &PublicKey, listing: u64) {
        let mut listings = self.nostrconnect_listings();
        let key = (group.to_owned(), *client);
        if listings.get(&key).map(|l| l.id) == Some(listing) {
            listings.remove(&key);
        }
    }

    /// Persists the client's grant, marked paired so a start restores it as
    /// it restores a remembered client's, then clears the unsettled mark of
    /// the accept that made `listing` and lets go of the listing, once
    /// `live` is seen to still serve there. Under the start lock, so a revoke
    /// or start either comes first, and this refuses, or after. A grant that
    /// is not stored, a client a config save unlisted meanwhile, or a mark
    /// that cannot be cleared fails the accept, which then rolls back, since
    /// a start would otherwise drop the client.
    fn settle_accept(
        &self,
        live: &LiveRelays,
        handler: &SignerHandler,
        client: &PublicKey,
        listing: u64,
        deadline: std::time::Instant,
    ) -> Result<(), KeepMobileError> {
        let _start_guard = lock_by(&self.mobile.bunker_start_lock, deadline)?;
        self.still_live(live)?;
        let owned = NostrconnectListing {
            id: listing,
            state: ListingState::Accepting,
        };
        if self
            .nostrconnect_listings()
            .get(&(live.group.clone(), *client))
            != Some(&owned)
        {
            return Err(KeepMobileError::BunkerNotRunning);
        }
        if !self.mobile.runtime.block_on(handler.pair_client(client)) {
            return Err(KeepMobileError::BunkerNotRunning);
        }
        let hex = client.to_hex();
        let stored = self
            .mobile
            .load_bunker_permissions(&live.group, &live.grant_scope)
            .iter()
            .any(|grant| grant.pubkey_hex == hex && grant.paired);
        if !stored {
            self.still_live(live)?;
            return Err(KeepMobileError::StorageError {
                msg: "The client's grant could not be stored".into(),
            });
        }
        self.with_bunker_config(&live.group, |stored| {
            // A config save does not take the start lock, so one since the
            // listing may have unlisted the client, which a start would then
            // not restore.
            if !stored
                .authorized_clients
                .iter()
                .any(|c| PublicKey::parse(c).ok() == Some(*client))
            {
                return Err(KeepMobileError::InvalidInput {
                    msg: "The client was taken off the authorized list while it was accepted"
                        .into(),
                });
            }
            stored
                .unsettled_nostrconnect
                .retain(|c| PublicKey::from_hex(c).ok() != Some(*client));
            crate::persistence::persist_bunker_config(
                &self.mobile.storage,
                &crate::bunker_config_key(&live.group),
                stored,
            )
        })?;
        self.settle_listing(&live.group, client, listing);
        Ok(())
    }

    /// `group`'s clients marked unsettled on disk.
    fn unsettled_clients(&self, group: &str) -> Result<HashSet<PublicKey>, KeepMobileError> {
        self.with_bunker_config(group, |stored| {
            Ok(stored
                .unsettled_nostrconnect
                .iter()
                .filter_map(|c| PublicKey::from_hex(c).ok())
                .collect())
        })
    }

    /// Whether an accept of `client` in this process is still in flight,
    /// rather than rolling back.
    fn accepting(&self, group: &str, client: &PublicKey) -> bool {
        self.listing_state(group, client) == Some(ListingState::Accepting)
    }

    fn listing_state(&self, group: &str, client: &PublicKey) -> Option<ListingState> {
        self.nostrconnect_listings()
            .get(&(group.to_owned(), *client))
            .map(|l| l.state)
    }

    /// Whether an accept or rollback here still owns `client`'s listing, so
    /// `finish_unsettled` leaves it alone.
    fn owns_listing(&self, group: &str, client: &PublicKey) -> bool {
        self.listing_state(group, client)
            .is_some_and(|state| state != ListingState::Unfinished)
    }

    /// Finishes the rollback of every unsettled accept, or only `only`'s,
    /// that neither an accept in flight here nor its rollback still owns: one
    /// a rollback could not finish, or one a previous process left. An accept
    /// in flight owns its listing, so a later listing of a client is never
    /// removed. Callers hold the start lock.
    fn finish_unsettled(
        &self,
        group: &str,
        only: Option<&PublicKey>,
    ) -> Result<(), KeepMobileError> {
        let mut result = Ok(());
        let mut clients = self.unsettled_clients(group)?;
        // An unfinished rollback here is retried even once its mark is gone.
        clients.extend(
            self.nostrconnect_listings()
                .iter()
                .filter(|((listed_under, _), l)| {
                    listed_under == group && l.state == ListingState::Unfinished
                })
                .map(|((_, client), _)| *client),
        );
        for client in clients {
            if only.is_some_and(|only| *only != client) || self.owns_listing(group, &client) {
                continue;
            }
            if let Err(e) = roll_back_listing(&self.mobile, group, &client) {
                result = Err(e);
            }
        }
        result
    }

    /// Undoes `authorize_nostrconnect` for a client it registered. Only while
    /// the listing is still `listing`: once a revoke took it out and a later
    /// accept listed the client again, that newer listing stays. The client
    /// is revoked on the server it was accepted on at once, without the
    /// start lock, and the relays `abandon` drops are dropped before the lock
    /// is waited for, each wait bounded by `by`. The rest needs the start
    /// lock: the client is revoked on any server started since, which
    /// restored the grants its listing let it be given, those grants are
    /// dropped from storage and the client is unlisted. When the lock cannot
    /// be taken by `by` a thread of its own does that once it can, so this
    /// returns by `by`. No start from here on restores the client, so only a
    /// start already holding the lock can serve it meanwhile, until it lets
    /// the lock go. The client stays marked unsettled on disk until both
    /// writes land, so a start never restores it, and a start or the next
    /// accept of the client finishes them.
    fn unauthorize(
        &self,
        group: &str,
        handler: &Arc<SignerHandler>,
        client: &PublicKey,
        listing: u64,
        abandon: impl std::future::Future<Output = ()> + Send + 'static,
        by: std::time::Instant,
    ) {
        self.mobile.runtime.block_on(handler.revoke_client(client));
        let owned = {
            let mut listings = self.nostrconnect_listings();
            match listings.get_mut(&(group.to_owned(), *client)) {
                Some(owned) if owned.id == listing => {
                    owned.state = ListingState::RollingBack;
                    true
                }
                _ => false,
            }
        };
        let abandoning = self.mobile.runtime.spawn(abandon);
        if let Ok(left) = time_left(by) {
            let _ = self
                .mobile
                .runtime
                .block_on(async { tokio::time::timeout(left, abandoning).await });
        }
        if !owned {
            return;
        }
        if let Ok(_start_guard) = lock_by(&self.mobile.bunker_start_lock, by) {
            finish_rollback(&self.mobile, group, handler, client, listing);
            return;
        }
        let (mobile, group_owned, accepted_on, rolled_back) = (
            Arc::clone(&self.mobile),
            group.to_owned(),
            Arc::clone(handler),
            *client,
        );
        let handed_off = std::thread::Builder::new()
            .name("nostrconnect-rollback".into())
            .spawn(move || {
                let _start_guard = mobile
                    .bunker_start_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                finish_rollback(&mobile, &group_owned, &accepted_on, &rolled_back, listing);
            });
        if let Err(e) = handed_off {
            tracing::warn!(error = %e, "could not hand off a nostrconnect rollback; finishing it here");
            let _start_guard = self.start_guard();
            finish_rollback(&self.mobile, group, handler, client, listing);
        }
    }

    /// `accept_nostrconnect`, bounded by `deadline`.
    fn accept_nostrconnect_by(
        &self,
        uri: String,
        approved_perms: Option<String>,
        account: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<(), KeepMobileError> {
        let request = parse_nostrconnect_request(&uri)?;
        let client = request.client_pubkey;
        let live = self.live_relays()?;
        if account.is_some_and(|account| !account.eq_ignore_ascii_case(&live.group))
            || self.mobile.active_bunker_group()?.as_deref() != Some(live.group.as_str())
        {
            return Err(KeepMobileError::BunkerConfigChanged);
        }
        let handler = live
            .handler
            .upgrade()
            .ok_or(KeepMobileError::BunkerNotRunning)?;
        if self.unsettled_clients(&live.group)?.contains(&client) {
            let _start_guard = lock_by(&self.mobile.bunker_start_lock, deadline)?;
            self.finish_unsettled(&live.group, Some(&client))?;
        }
        self.refuse_to_register(&live.group, &handler, &client)?;

        let mut joined = self.join_client_relays(&live, &request, deadline)?;
        let listing = match self.authorize_nostrconnect(
            &live,
            &handler,
            &request,
            approved_perms.as_deref(),
            &mut joined,
            deadline,
        ) {
            Ok(listing) => listing,
            Err(e) => {
                // Drops the route only if this attempt installed it, never one
                // an earlier accept of the same client did. Waited for only
                // as long as a rollback's, since it waits on the pool.
                let relays = live.relays.clone();
                let abandoning = self
                    .mobile
                    .runtime
                    .spawn(async move { relays.abandon(joined).await });
                let by = deadline.max(std::time::Instant::now()) + NOSTRCONNECT_ROLLBACK_GRACE;
                if let Ok(left) = time_left(by) {
                    let _ = self
                        .mobile
                        .runtime
                        .block_on(async { tokio::time::timeout(left, abandoning).await });
                }
                return Err(e);
            }
        };
        // Returns once one relay accepted the response, so a slow relay
        // cannot run it past the deadline after the client has it.
        let sent = self.mobile.runtime.block_on(async {
            tokio::time::timeout(
                time_left(deadline)?,
                live.relays.send_nostrconnect_response(&request, &joined),
            )
            .await
            .map_err(|_| KeepMobileError::Timeout)?
            .map_err(|e| KeepMobileError::NetworkError { msg: e.to_string() })
        });
        // A teardown bumps the generation without the start lock, so it can
        // land after the check in `authorize_nostrconnect`. One that lands
        // while the send fails is reported over the send's error, so the app
        // can offer a start.
        let settled = sent
            .and_then(|()| self.settle_accept(&live, &handler, &client, listing, deadline))
            .map_err(|e| self.still_live(&live).err().unwrap_or(e));
        if let Err(e) = settled {
            let relays = live.relays.clone();
            let by = deadline.max(std::time::Instant::now()) + NOSTRCONNECT_ROLLBACK_GRACE;
            self.unauthorize(
                &live.group,
                &handler,
                &client,
                listing,
                async move { relays.abandon(joined).await },
                by,
            );
            return Err(e);
        }
        Ok(())
    }

    /// What a start reads, under the start lock and `cert_pin_lock`, to join
    /// the relays of the `nostrconnect://` clients `live`'s engine restored
    /// again once it lets them go: the clients and their stored relays, and
    /// the stored pins and strict pinning setting, which the server's own
    /// handshakes were set up from. `None` when there is nothing to join.
    async fn plan_rejoin(&self, live: LiveRelays) -> Option<NostrconnectRejoin> {
        let engine = live.handler.upgrade()?;
        let read = (|| {
            let stored = self
                .with_bunker_config(&live.group, |stored| Ok(stored.nostrconnect_relays.clone()))?;
            let pins =
                crate::persistence::load_cert_pins(&self.mobile.storage)?.unwrap_or_default();
            Ok::<_, KeepMobileError>((stored, pins, self.mobile.get_strict_cert_pinning()?))
        })();
        let (stored, pins, strict) = match read {
            Ok(read) => read,
            Err(e) => {
                tracing::warn!(error = %e, "nostrconnect clients' relays not joined: their config cannot be read");
                return None;
            }
        };
        if stored.is_empty() {
            return None;
        }
        let restored: HashSet<PublicKey> = engine
            .list_clients()
            .await
            .into_iter()
            .map(|app| app.pubkey)
            .collect();
        let clients: Vec<(PublicKey, Vec<String>)> = stored
            .into_iter()
            .filter_map(|(client, relays)| {
                PublicKey::from_hex(&client)
                    .ok()
                    .filter(|c| restored.contains(c))
                    .map(|c| (c, relays))
            })
            .collect();
        (!clients.is_empty()).then_some(NostrconnectRejoin {
            live,
            engine,
            clients,
            pins,
            strict,
        })
    }

    /// Joins the relays of the clients `plan` holds again, so each reaches
    /// a server started after its accept. Runs without the start lock or
    /// `cert_pin_lock`, so a revoke, an accept or a teardown is not held up
    /// by the probes and dials. Each relay goes through the checks the
    /// accept ran, with only the pins `plan` read (see
    /// [`Self::a_start_may_dial`]), and those that pass are dialed through
    /// the proxy the server was started with. The clients are routed only
    /// under the start lock, once the server is seen to still serve and
    /// each client to still be listed and registered there, so a revoke made
    /// meanwhile, which stops the server, leaves its client unrouted. A
    /// client none of whose relays passes or is reached stays listed with
    /// its grant, but unreachable until a later start joins one. Nothing
    /// here fails the start.
    fn rejoin_nostrconnect_clients<P, F>(&self, plan: NostrconnectRejoin, probe: P)
    where
        P: Fn(String, keep_frost_net::CertificatePinSet, bool, Option<std::net::SocketAddr>) -> F,
        F: std::future::Future<Output = Result<(), keep_frost_net::FrostNetError>>,
    {
        let NostrconnectRejoin {
            live,
            engine,
            clients,
            pins,
            strict,
        } = plan;
        let proxy = live.proxy;
        let rejoined = self.mobile.runtime.block_on(async {
            let deadline = tokio::time::Instant::now() + NOSTRCONNECT_ACCEPT_TIMEOUT;
            let mut dialable: HashMap<String, bool> = HashMap::new();
            let mut passing = Vec::new();
            for (client, client_relays) in clients {
                let mut passed = Vec::new();
                for relay in client_relays {
                    let ok = match dialable.get(&relay) {
                        Some(ok) => *ok,
                        None => {
                            let ok = Self::a_start_may_dial(
                                &relay, &pins, strict, proxy, deadline, &probe,
                            )
                            .await;
                            dialable.insert(relay.clone(), ok);
                            ok
                        }
                    };
                    if ok {
                        passed.push(relay);
                    }
                }
                if passed.is_empty() {
                    tracing::warn!(client = %&client.to_hex()[..8], "no relay of a nostrconnect client passed its checks; it cannot be reached");
                } else {
                    passing.push((client, passed));
                }
            }
            if passing.is_empty() || self.still_live(&live).is_err() {
                return None;
            }
            match live
                .relays
                .rejoin(&passing, proxy, NOSTRCONNECT_RELAY_TIMEOUT)
                .await
            {
                Ok(rejoined) => Some((rejoined, passing)),
                Err(e) => {
                    tracing::warn!(error = %e, "nostrconnect clients' relays could not be joined");
                    None
                }
            }
        });
        let Some((rejoined, passing)) = rejoined else {
            return;
        };
        let routed = match lock_by(
            &self.mobile.bunker_start_lock,
            std::time::Instant::now() + NOSTRCONNECT_RELAY_TIMEOUT,
        ) {
            Ok(_start_guard) if self.still_live(&live).is_ok() => {
                match listed_clients(&self.mobile, &live.group) {
                    Ok(listed) => {
                        let registered: HashSet<PublicKey> = self
                            .mobile
                            .runtime
                            .block_on(engine.list_clients())
                            .into_iter()
                            .map(|app| app.pubkey)
                            .collect();
                        live.relays.route_rejoined(&rejoined, |client| {
                            listed.contains(client) && registered.contains(client)
                        })
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "nostrconnect clients not routed: the authorized client list cannot be read");
                        Vec::new()
                    }
                }
            }
            _ => Vec::new(),
        };
        for (client, _) in passing.iter().filter(|(c, _)| !routed.contains(c)) {
            tracing::warn!(client = %&client.to_hex()[..8], "a nostrconnect client was not rejoined; it cannot be reached");
        }
        self.mobile
            .runtime
            .block_on(live.relays.release_rejoined(rejoined));
    }

    /// Whether a start may dial `relay` for a `nostrconnect://` client: the
    /// checks its accept ran, with only the stored `pins`. A relay that is
    /// invalid or internal, a `wss://` one whose host has no stored pin, or
    /// one whose certificate `probe` finds does not match its pin is not
    /// dialed. One the probe cannot reach by `deadline` is dialed directly,
    /// as at the accept, since its handshake is checked against the stored
    /// pin. Through a `proxy` it is not: it is dialed only after a probe saw
    /// its pin. The live socket and its reconnects enforce the stored pin in
    /// their own handshake, proxied or not, and requiring the probe as well
    /// is kept as a conservative policy pending a separate decision.
    async fn a_start_may_dial<P, F>(
        relay: &str,
        pins: &keep_frost_net::CertificatePinSet,
        strict: bool,
        proxy: Option<std::net::SocketAddr>,
        deadline: tokio::time::Instant,
        probe: &P,
    ) -> bool
    where
        P: Fn(String, keep_frost_net::CertificatePinSet, bool, Option<std::net::SocketAddr>) -> F,
        F: std::future::Future<Output = Result<(), keep_frost_net::FrostNetError>>,
    {
        if let Err(e) = crate::network::validate_relay_urls(&[relay.to_owned()]) {
            tracing::warn!(relay = %relay, error = %e, "not joining a nostrconnect relay that is not allowed");
            return false;
        }
        if crate::wss_relay_lacks_pin(relay, pins) {
            tracing::warn!(relay = %relay, "not joining a nostrconnect relay with no stored pin; a start learns none");
            return false;
        }
        if !relay.starts_with("wss://") {
            return true;
        }
        match tokio::time::timeout_at(
            deadline,
            probe(relay.to_owned(), pins.clone(), strict, proxy),
        )
        .await
        {
            Ok(Ok(())) => true,
            Ok(Err(
                e @ (keep_frost_net::FrostNetError::CertificatePinMismatch { .. }
                | keep_frost_net::FrostNetError::CertificatePinMissing { .. }),
            )) => {
                tracing::error!(relay = %relay, error = %e, "not joining a nostrconnect relay whose certificate does not match its pin");
                false
            }
            Ok(Err(e)) if proxy.is_some() => {
                tracing::warn!(relay = %relay, error = %e, "not joining a proxied nostrconnect relay whose pin the probe could not confirm");
                false
            }
            Err(_) if proxy.is_some() => {
                tracing::warn!(relay = %relay, "not joining a proxied nostrconnect relay whose probe ran out of time");
                false
            }
            Ok(Err(e)) => {
                tracing::warn!(relay = %relay, error = %e, "nostrconnect relay not probed; its handshake is checked against its pin");
                true
            }
            Err(_) => {
                tracing::warn!(relay = %relay, "nostrconnect relay probe ran out of time; its handshake is checked against its pin");
                true
            }
        }
    }
}

/// What [`BunkerHandler::plan_rejoin`] read for a rejoin.
struct NostrconnectRejoin {
    live: LiveRelays,
    engine: Arc<SignerHandler>,
    clients: Vec<(PublicKey, Vec<String>)>,
    pins: keep_frost_net::CertificatePinSet,
    strict: bool,
}

/// The certificate check a start runs on a `nostrconnect://` client's
/// pinned relay.
async fn probe_pinned_relay(
    relay: String,
    pins: keep_frost_net::CertificatePinSet,
    strict: bool,
    proxy: Option<std::net::SocketAddr>,
) -> Result<(), keep_frost_net::FrostNetError> {
    keep_frost_net::verify_relay_certificate(&relay, &pins, strict, proxy)
        .await
        .map(|_| ())
}

#[uniffi::export]
impl BunkerHandler {
    #[uniffi::constructor]
    pub fn new(mobile: Arc<KeepMobile>) -> Self {
        Self {
            mobile,
            status: Arc::new(AtomicU8::new(STATUS_STOPPED)),
            bunker_url: std::sync::Mutex::new(None),
            lifecycle: std::sync::Mutex::new(Lifecycle::default()),
            serving: std::sync::Mutex::new(Arc::new(AtomicBool::new(false))),
            relays: LiveRelaysSlot::default(),
        }
    }

    /// Starts the bunker through the stored loopback proxy when it is
    /// enabled. A proxy config that cannot be read is an error, never a
    /// direct start.
    ///
    /// `account`, the group hex `get_bunker_config` named, refuses the start
    /// with `BunkerConfigChanged` when the node is built on another account
    /// or another account is active, and with `BunkerTurnedOff` when
    /// that account's bunker is turned off. A refused start stops nothing
    /// and writes nothing.
    ///
    /// Before it serves, a start revokes what the account is still owed from
    /// a revoke that failed or did not finish, either those clients or every
    /// client. When that fails too, it rotates the transport key and connect
    /// secret and revokes every client instead, and sends `callbacks` one
    /// `on_log` event per client that cut off, with that client's hex pubkey
    /// as `app` and `revoked_with_every_client` as `action`, whether or not
    /// the start then succeeds. When neither lands the start fails with that
    /// error and the revokes stay owed. A record of what is owed that will
    /// not load or parse fails the start with `BunkerRevokesUnreadable`, and
    /// `reset_unreadable_bunker_revokes` is the way out of one that never
    /// reads.
    #[uniffi::method(default(account = None))]
    pub fn start_bunker(
        &self,
        relays: Vec<String>,
        callbacks: Arc<dyn BunkerCallbacks>,
        account: Option<String>,
    ) -> Result<(), KeepMobileError> {
        self.do_start_bunker(
            relays,
            callbacks,
            crate::ProxyChoice::Stored,
            account.as_deref(),
        )
    }

    #[uniffi::method(default(account = None))]
    pub fn start_bunker_with_proxy(
        &self,
        relays: Vec<String>,
        callbacks: Arc<dyn BunkerCallbacks>,
        proxy_host: String,
        proxy_port: u16,
        account: Option<String>,
    ) -> Result<(), KeepMobileError> {
        let proxy = crate::network::parse_loopback_proxy(&proxy_host, proxy_port)?;
        self.do_start_bunker(
            relays,
            callbacks,
            crate::ProxyChoice::Given(proxy),
            account.as_deref(),
        )
    }

    pub fn stop_bunker(&self) {
        // Held throughout, so no start publishes between the signal and the
        // clears below, and the URL cleared is the stopped server's, since a
        // start publishes it with `serving` under this lock.
        let mut lifecycle = self.lifecycle();
        if let Some(tx) = lifecycle.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if lifecycle.starting {
            lifecycle.stop_requested = true;
        }
        let serving = Arc::clone(&self.serving.lock().unwrap_or_else(|e| e.into_inner()));
        serving.store(false, Ordering::Release);
        *self.bunker_url.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // Only the stopped server's pool, as `run_server` does.
        let mut relays = self.relays.lock().unwrap_or_else(|e| e.into_inner());
        if relays
            .as_ref()
            .is_some_and(|live| Arc::ptr_eq(&live.serving, &serving))
        {
            *relays = None;
        }
        drop(lifecycle);
    }

    /// Reads a `nostrconnect://` URI for the approval prompt, with no side
    /// effects. The relays it lists are already filtered: invalid or internal
    /// ones, ones carrying control characters, repeats of one listed earlier
    /// however spelled, and any past the tenth are dropped, and a URI left
    /// with none is refused.
    /// `already_connected` is set for a client `accept_nostrconnect` would
    /// refuse as already authorized. An unsettled listing no accept here owns
    /// does not count, since the accept rolls it back before that check.
    pub fn parse_nostrconnect(&self, uri: String) -> Result<NostrConnectInfo, KeepMobileError> {
        let request = parse_nostrconnect_request(&uri)?;
        let Some(group) = self.mobile.active_bunker_group()? else {
            return Ok(NostrConnectInfo::new(&request, false));
        };
        let mut listed = listed_clients(&self.mobile, &group)?;
        let client = request.client_pubkey;
        if !self.owns_listing(&group, &client) && self.unsettled_clients(&group)?.contains(&client)
        {
            listed.remove(&client);
        }
        let handler = self.live_handler(&group);
        let already_connected =
            self.is_authorized(&listed, handler.as_deref(), &request.client_pubkey);
        Ok(NostrConnectInfo::new(&request, already_connected))
    }

    /// Accepts a `nostrconnect://` request the user approved: the running
    /// bunker joins the client's relays, the client is registered with
    /// `approved_perms` narrowed to what the request asked for (just what it
    /// asked for when `None`, and the bunker's connect grant when it asked
    /// for nothing), and the connect response carrying the client's secret
    /// is sent to it. The client is then listed in `authorized_clients` with
    /// its grant and relays persisted, and `revoke_client` and
    /// `revoke_all_clients` cover it as they do one that sent `connect`. Its
    /// relays carry only its own responses, never another client's.
    ///
    /// The client's relays are checked as the bunker's own are: certificate
    /// pins are learned or enforced and strict pinning applies, and a
    /// mismatch or a set with no usable relay is an error. A pin learned here
    /// is enforced on the handshake of the socket the bunker then opens to
    /// the relay. They are dialed through the proxy the bunker was started
    /// with, all at once, and the whole accept is bounded by one deadline.
    /// Through a proxy a pinned relay is joined only once a probe saw its
    /// pin, and the proxied socket and its reconnects enforce that pin in
    /// their handshake as a direct one does.
    ///
    /// The client's secret is only echoed back. It never becomes a secret the
    /// bunker accepts on `connect`. A client already authorized is refused,
    /// with its grant left as it was: revoke it first to accept it again.
    ///
    /// Fails with `BunkerNotRunning` when the bunker is stopped, or is
    /// stopped, revoked, rotated or torn down while this runs. A revoke does
    /// not wait on the client's relays being dialed or answered; it can wait
    /// behind a start that is itself waiting for this accept's certificate
    /// probes, which the deadline bounds. On any error the client is left
    /// unauthorized and the relays this call joined are dropped.
    ///
    /// Every later start restores the client's grant and joins its relays
    /// again, through the checks above with only the pins already stored: a
    /// start learns no pin. A relay that fails them is skipped, and a client
    /// with none left stays listed with its grant but cannot be reached
    /// until a start can join one; the start does not fail for it.
    ///
    /// `account`, the group hex `get_bunker_config` named, refuses the accept
    /// with `BunkerConfigChanged`, touching nothing, when the running bunker
    /// serves another account.
    #[uniffi::method(default(account = None))]
    pub fn accept_nostrconnect(
        &self,
        uri: String,
        approved_perms: Option<String>,
        account: Option<String>,
    ) -> Result<(), KeepMobileError> {
        let deadline = std::time::Instant::now() + NOSTRCONNECT_ACCEPT_TIMEOUT;
        self.accept_nostrconnect_by(uri, approved_perms, account.as_deref(), deadline)
    }

    /// Revokes a single client: drops its grants in the running engine, so any
    /// remembered (auto-approved) kinds stop signing immediately, and its
    /// persisted grants, so a later start does not restore them, and takes it
    /// out of `authorized_clients`. The pubkey is the client's hex-encoded
    /// x-only public key.
    ///
    /// The client still holds the connect secret, which would let it connect
    /// again under this key or a fresh one, so the running bunker is stopped
    /// and the secret replaced: the caller starts it again, and publishes the
    /// new URL. The transport key stays, so other clients' remembered grants
    /// stay, and those that sign without sending `connect` again carry on. A
    /// client that was only connected loses its session at the stop, and one
    /// that sends `connect` again needs the new URL.
    ///
    /// The new secret, the client's removal and a pending mark are written
    /// together, and its grants dropped after. A start never restores a
    /// pending client's grants, so once that write lands the revoke holds even
    /// if dropping them fails, and that is not an error. The bunker is left
    /// stopped either way.
    ///
    /// The client is recorded as owed a revoke before any of this, and stays
    /// recorded until that write lands. On `Err` the write failed, so the
    /// transport key and connect secret are rotated where they can be, with
    /// the client unlisted in that same write, and every later start of the
    /// account revokes the client again before it serves, as `start_bunker`
    /// describes. A record that could not be written is held for this
    /// process instead. Should the process die then, the rotation still holds
    /// the revoke, since grants are scoped to the old transport key, the
    /// connect secret is new, and an unlisted client is not readmitted
    /// without it. Only a rotation that failed too,
    /// followed by the process dying, loses the revoke. Callers must not
    /// report success on `Err`.
    ///
    /// `account`, the group hex `get_bunker_config` named, refuses the revoke
    /// with `BunkerConfigChanged`, touching nothing, when another account is
    /// active. One switched to while the revoke waited on a start leaves the
    /// client owed its revoke at the account's next start.
    #[uniffi::method(default(account = None))]
    pub fn revoke_client(
        &self,
        pubkey: String,
        account: Option<String>,
    ) -> Result<(), KeepMobileError> {
        let pubkey = PublicKey::from_hex(&pubkey).map_err(|_| KeepMobileError::InvalidInput {
            msg: "Invalid client pubkey hex".into(),
        })?;
        let group = self.mobile.require_bunker_group(account.as_deref())?;
        self.revoke_recorded(
            &group,
            RevokeTargets::Clients(BTreeSet::from([pubkey.to_hex()])),
        )
    }

    /// Revokes every client: in the running engine, in the persisted grants
    /// and in `authorized_clients`, and with a new connect secret, as
    /// `revoke_client` does for one, `account` and the record of what is owed
    /// included. A revoke of every client owed stays one, whatever single
    /// revokes are recorded after it.
    #[uniffi::method(default(account = None))]
    pub fn revoke_all_clients(&self, account: Option<String>) -> Result<(), KeepMobileError> {
        let group = self.mobile.require_bunker_group(account.as_deref())?;
        self.revoke_recorded(&group, RevokeTargets::All)
    }

    /// The way out when every start fails with `BunkerRevokesUnreadable`
    /// because the record of the revokes still owed will not load or parse,
    /// for the app to offer the user as an explicit reset of the bunker
    /// connections. A passing storage fault gives the same error, so the app
    /// retries the start before it offers this. The record is replaced
    /// by a revoke of every client for every account held or set aside, so
    /// each account's next start revokes all its clients and gets a new
    /// connect secret before it serves.
    ///
    /// `StorageNotFound` when no record is stored and `InvalidInput` when it
    /// loads, and an error when the accounts held cannot be read, all
    /// writing nothing.
    pub fn reset_unreadable_bunker_revokes(&self) -> Result<(), KeepMobileError> {
        let _shares = self.mobile.share_locks();
        let _start_guard = self.start_guard();
        self.mobile.reset_unreadable_revoke_record()
    }

    /// Discards the bunker record from before per-account state when it is
    /// stored but will not load, or cannot be given to an account, which
    /// otherwise holds every account's bunker back, with the global grants
    /// when they can be read. Its clients are lost for good, so this is for
    /// the user to choose, never for a routine path. Nothing changes when
    /// the record is absent, or loads and can be given to an account. One
    /// that loads is discarded too while the accounts it may not go to
    /// cannot be read, since its move waits on them. `account` refuses it
    /// as it refuses a revoke. With no `account` and no account active it
    /// runs only while no account is held here and at most one share is set
    /// aside, as on a device whose last share is set aside, whatever the
    /// pointer names. Any account held or set aside may own the record, as
    /// the global relay config that names its owner may not read, so
    /// otherwise this is refused until the other share is restored or an
    /// account is selected. The one share set aside is probed, and the
    /// discard runs only once the platform confirms it lost, so the platform
    /// must have its probe cipher set for this call when exactly one share
    /// is set aside. One that still loads is restored first, and one that
    /// could not be checked is refused until it can. The platform calls
    /// `old_settings_discard_probe_target` first, unlocks its probe cipher
    /// for the share it names if any, and passes that result back as
    /// `expected_set_aside`. When the one share set aside is not the share
    /// named there, or one is set aside and `None` was passed, this is
    /// refused with `SetAsideShareChanged` before any probe, so the platform
    /// asks again and prompts the user again. It is ignored with an
    /// `account`, but one that is not 64 hex characters is `InvalidShare`
    /// first, as for other group pubkeys. With no `account` and an account
    /// active, one passed is refused with `SetAsideShareChanged` too, as
    /// when an account was selected since the platform asked, so the
    /// discard the user confirmed for no account never runs for that one.
    /// With an account active, a record that loads and goes to another
    /// account held or set aside is refused too, so that account's clients
    /// and the global grants are not lost from this one.
    ///
    /// Each refusal is `BunkerDiscardRefused` with its reason, changing
    /// nothing. `StorageError` is a storage fault, such as the accounts held
    /// or set aside not reading, or a platform delete failing.
    #[uniffi::method(default(account = None, expected_set_aside = None))]
    pub fn discard_unreadable_bunker_record(
        &self,
        account: Option<String>,
        expected_set_aside: Option<String>,
    ) -> Result<(), KeepMobileError> {
        if let Some(expected) = expected_set_aside.as_deref() {
            crate::network::validate_hex_pubkey(expected)?;
        }
        let _shares = self.mobile.share_locks();
        let active = match self.old_settings_discard_plan(account.as_deref())? {
            OldSettingsDiscardPlan::ForAccount(_)
                if account.is_none() && expected_set_aside.is_some() =>
            {
                return Err(KeepMobileError::BunkerDiscardRefused {
                    reason: BunkerDiscardRefusal::SetAsideShareChanged,
                });
            }
            OldSettingsDiscardPlan::ForAccount(group) => Some(group),
            OldSettingsDiscardPlan::Refused(reason) => {
                return Err(KeepMobileError::BunkerDiscardRefused { reason });
            }
            OldSettingsDiscardPlan::NoAccount { set_aside } => {
                self.refuse_unless_set_aside_lost(&set_aside, expected_set_aside.as_deref())?;
                None
            }
        };
        self.mobile
            .discard_unreadable_old_bunker_config(active.as_deref())
    }

    /// The group pubkey hex of the one set-aside share that
    /// `discard_unreadable_bunker_record` with this `account` would probe
    /// now, as `list_quarantined_shares` lists it, so the platform unlocks
    /// its probe cipher for that share and passes this back as its
    /// `expected_set_aside`. `None` when nothing is set aside, or the discard
    /// would not probe: it runs for an account, named or active, or is
    /// refused first because another account is held or more than one share
    /// is set aside. Changes nothing in the core, under the share locks, and
    /// fails as the discard would on the same storage faults. Reading the
    /// active account goes through the platform's active share getter, as the
    /// discard does.
    #[uniffi::method(default(account = None))]
    pub fn old_settings_discard_probe_target(
        &self,
        account: Option<String>,
    ) -> Result<Option<String>, KeepMobileError> {
        let _shares = self.mobile.share_locks();
        Ok(match self.old_settings_discard_plan(account.as_deref())? {
            OldSettingsDiscardPlan::NoAccount { set_aside } => set_aside.into_iter().next(),
            OldSettingsDiscardPlan::ForAccount(_) | OldSettingsDiscardPlan::Refused(_) => None,
        })
    }

    /// The account the bunker settings from before per-account state moved
    /// to, after moving them if they are still to move, so the app can carry
    /// its own per-account markers over once. `None` when there were none,
    /// they went to no account, or `clear_legacy_bunker_owner` was called. An
    /// error while they are there and their account cannot be told yet.
    pub fn legacy_bunker_owner(&self) -> Result<Option<String>, KeepMobileError> {
        self.mobile.legacy_bunker_owner()
    }

    /// Forgets the account `legacy_bunker_owner` names.
    pub fn clear_legacy_bunker_owner(&self) -> Result<(), KeepMobileError> {
        self.mobile.clear_legacy_bunker_owner()
    }

    /// Applies the app's marks from before bunker state was per account, in
    /// one call, and forgets the account `legacy_bunker_owner` names.
    ///
    /// The marks go to the account the old settings moved to, while it is
    /// held or set aside. Once its share is gone, its bunker state is erased
    /// as a share delete erases it instead. When that account cannot be read
    /// they go to every account held or set aside,
    /// the legacy single share included, since any of them may be it. That
    /// can also revoke clients paired on other accounts since the upgrade,
    /// so the app calls this once, right after the upgrade and before the
    /// user pairs anything new.
    ///
    /// `revoke_all` revokes every client of each account as
    /// `revoke_all_clients` does. Either mark gives each a new transport key
    /// and connect secret as `rotate_bunker_credentials` does, so the old
    /// bunker URL stays dead after a revoke. A bunker running for one of them is stopped first, and the
    /// caller starts it again. With neither mark set, or no account to
    /// apply them to, the owner is forgotten and nothing is applied.
    ///
    /// The marks and their accounts are stored as a plan before the owner
    /// is forgotten, and each account leaves the plan once its write lands.
    /// Until the plan is done every call finishes it, whatever marks it is
    /// given, and touches no account already done. An account whose write
    /// fails is returned in `failed` and stays in the plan, without holding
    /// back the others, and its bunker refuses to start with
    /// `BunkerLegacyMarksPending` until a later call applies them. An
    /// account whose share is gone by then leaves the plan unwritten and its
    /// bunker state erased as a share delete erases it, and is not in
    /// `accounts`. One whose erase fails is marked to erase, or when that
    /// mark cannot be written either is in `failed` and stays in the plan.
    ///
    /// While the old settings are not moved yet the blocking error is
    /// returned, and an error when the accounts held cannot be read, none
    /// of them applying anything. A plan stored that loads but does not
    /// parse is replaced by one of both marks over every account held or
    /// set aside, the legacy single share included, as for an owner that
    /// cannot be read, and left as it is while those accounts cannot be
    /// read. One that will not load is `BunkerLegacyMarksUnreadable` and
    /// written over by nothing, as the fault may pass. Every bunker refuses
    /// to start with `BunkerLegacyMarksPending` while the plan does not
    /// parse and `BunkerLegacyMarksUnreadable` while it does not load, and
    /// `reset_unreadable_legacy_marks` is the way out of one that never
    /// loads. An error writing the plan after an account's write
    /// landed leaves that account applied and still in the plan, so the
    /// next call applies the marks to it again, which leaves it revoked and
    /// rotated just the same.
    pub fn adopt_legacy_bunker_marks(
        &self,
        marks: LegacyBunkerMarks,
    ) -> Result<LegacyMarkAdoption, KeepMobileError> {
        let _shares = self.mobile.share_locks();
        let _start_guard = self.start_guard();
        self.adopt_legacy_marks_locked(marks)
    }

    /// The way out when `adopt_legacy_bunker_marks` and every start keep
    /// failing with `BunkerLegacyMarksUnreadable` because the plan it left
    /// will not load, for the app to offer the user as an explicit reset of
    /// the bunker connections. A plan that does not parse is reset too, as
    /// adoption widens it. The plan is replaced by both marks over every account
    /// held or set aside, the legacy single share included, which are then
    /// applied as `adopt_legacy_bunker_marks` applies them, and its result
    /// returned. It revokes more than the lost plan may have named and
    /// drops nothing.
    ///
    /// `StorageNotFound` when no plan is stored and `InvalidInput` when the
    /// plan loads, and an error when the accounts held cannot be read, all
    /// writing nothing.
    pub fn reset_unreadable_legacy_marks(&self) -> Result<LegacyMarkAdoption, KeepMobileError> {
        let _shares = self.mobile.share_locks();
        let _start_guard = self.start_guard();
        self.mobile.reset_unreadable_legacy_marks_plan()?;
        self.adopt_legacy_marks_locked(LegacyBunkerMarks::default())
    }

    /// Rotate the bunker credentials: generate a fresh transport secret (new
    /// bunker pubkey) and connect secret (new URL) and persist them, so any
    /// previously distributed `bunker://` URL can no longer pair or sign — the
    /// remedy for a leaked URL. Signals any running bunker to stop (dropping its
    /// in-memory grants) and clears the client list and the stored grants, as
    /// revoking every client does; the caller restarts it to obtain and
    /// publish the new URL, and existing clients must re-pair.
    ///
    /// A start in flight on this handler is cancelled and fails with
    /// `BunkerStoppedWhileStarting`; the caller starts it again.
    ///
    /// On `Err`, rotation did NOT happen and the previous (possibly leaked)
    /// credential is still valid — callers must not report success.
    ///
    /// `account` refuses the rotation as it refuses a revoke.
    #[uniffi::method(default(account = None))]
    pub fn rotate_bunker_credentials(
        &self,
        account: Option<String>,
    ) -> Result<(), KeepMobileError> {
        let group = self.mobile.require_bunker_group(account.as_deref())?;
        // Serialize against `do_start_bunker`, which holds this from before it
        // reads the keys until it publishes: any start either published (and
        // the stop below signals it) or is waiting here, and the stop below
        // cancels one started through this handler.
        let _start_guard = self.start_guard();
        self.mobile.require_bunker_group(Some(&group))?;

        // Signal the running bunker to stop so its old keys/URL and grants tear
        // down; server shutdown completes asynchronously in its own task.
        self.stop_serving();
        // Every client pairs again, so none is readmitted without the new
        // secret.
        self.rewrite_bunker_config(&group, true, clear_all_clients)?;
        self.finish_clearing_clients(&group);
        Ok(())
    }

    /// Drops the stored grants and the nostrconnect listings of `group`'s
    /// clients once a write cleared them with `clear_all_clients`.
    fn finish_clearing_clients(&self, group: &str) {
        if let Err(e) = self.finish_pending_revokes(group) {
            tracing::warn!(error = %e, "revoked grants are still stored; a start will not restore them");
        }
        self.nostrconnect_listings()
            .retain(|(listed_under, _), _| listed_under != group);
    }

    /// The URL of the bunker started here, while it still serves, not torn
    /// down since, and the account it serves is the active one.
    pub fn get_bunker_url(&self) -> Option<String> {
        let published = self
            .bunker_url
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        if !published.serving.load(Ordering::Acquire)
            || *self.mobile.live_generation.borrow() != published.generation
        {
            return None;
        }
        let active = self.mobile.active_bunker_group().ok().flatten()?;
        if active != published.group {
            return None;
        }
        // An engine another start replaced on this account no longer gives
        // out its URL.
        let engine = published.handler.upgrade()?;
        if !Arc::ptr_eq(&engine, &self.live_handler(&published.group)?) {
            return None;
        }
        match (published.secret, engine.connect_secret()) {
            (Some(was), Some(now)) => Some(keep_nip46::replace_bunker_secret(
                &published.url,
                &was,
                &now,
            )),
            _ => Some(published.url),
        }
    }

    pub fn get_bunker_status(&self) -> BunkerStatus {
        match self.load_status() {
            STATUS_STARTING => BunkerStatus::Starting,
            STATUS_RUNNING => BunkerStatus::Running,
            STATUS_ERROR => BunkerStatus::Error,
            _ => BunkerStatus::Stopped,
        }
    }

    /// Every client that is listed or registered in the serving bunker,
    /// sorted by pubkey. One the engine holds that is not listed is returned
    /// as `Unauthorized`, so the app can see it. Works with the bunker
    /// stopped. A config that cannot be read is an error.
    ///
    /// `account`, the group hex `get_bunker_config` named, refuses the read
    /// with `BunkerConfigChanged` once another account is active.
    #[uniffi::method(default(account = None))]
    pub fn list_bunker_clients(
        &self,
        account: Option<String>,
    ) -> Result<Vec<BunkerClientRecord>, KeepMobileError> {
        let Some(group) = self.read_group(account.as_deref())? else {
            return Ok(Vec::new());
        };
        let config = self.client_config_snapshot(&group)?;
        let engine = self.serving_engine_clients(&group);
        let stored_grants: HashMap<PublicKey, keep_core::relay::StoredBunkerPermission> = config
            .grant_scope
            .as_deref()
            .map(|scope| {
                self.mobile
                    .load_bunker_permissions(&group, scope)
                    .into_iter()
                    .filter_map(|grant| {
                        PublicKey::from_hex(&grant.pubkey_hex)
                            .ok()
                            .map(|pk| (pk, grant))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut clients: Vec<PublicKey> = config
            .listed
            .iter()
            .chain(engine.keys())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        clients.sort_by_key(PublicKey::to_hex);
        Ok(clients
            .into_iter()
            .map(|client| {
                let app = engine.get(&client);
                let stored = stored_grants.get(&client);
                let metadata = config.metadata.get(&client);
                // Sanitized before the blank check, so a name of hidden
                // characters alone falls through to the next.
                let name = [
                    metadata.map(|m| m.name.as_str()),
                    app.map(|app| app.name.as_str()),
                    stored.map(|grant| grant.name.as_str()),
                ]
                .into_iter()
                .flatten()
                .map(|name| keep_nip46::handler::sanitize_prompt_field(name, 64))
                .find(|name| !name.trim().is_empty())
                .unwrap_or_else(|| fallback_client_name(&client));
                let methods = app
                    .map(|app| app.permissions)
                    .or_else(|| {
                        stored.map(|grant| Permission::from_bits_truncate(grant.permissions))
                    })
                    .map(|perms| {
                        perms
                            .method_names()
                            .into_iter()
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let relays = config.relays.get(&client).cloned();
                let state = self.client_state(&config, app, &client);
                BunkerClientRecord {
                    pubkey: client.to_hex(),
                    name,
                    uses_bunker_relays: relays.is_none(),
                    relays: relays.unwrap_or_default(),
                    connected_at: metadata.map(|m| m.connected_at),
                    last_used_at: app
                        .filter(|_| state == BunkerClientState::Live)
                        .map(|app| app.last_used.as_secs()),
                    methods,
                    state,
                    account: Some(group.clone()),
                }
            })
            .collect())
    }

    /// Where the client with this hex or npub key stands. Works with the
    /// bunker stopped. A config that cannot be read is an error.
    /// `account` refuses the read as it refuses a listing.
    #[uniffi::method(default(account = None))]
    pub fn bunker_client_state(
        &self,
        pubkey: String,
        account: Option<String>,
    ) -> Result<BunkerClientState, KeepMobileError> {
        let client = PublicKey::parse(&pubkey).map_err(|_| KeepMobileError::InvalidInput {
            msg: "Invalid client pubkey".into(),
        })?;
        let Some(group) = self.read_group(account.as_deref())? else {
            return Ok(BunkerClientState::Unauthorized);
        };
        let config = self.client_config_snapshot(&group)?;
        let engine = self.serving_engine_clients(&group);
        Ok(self.client_state(&config, engine.get(&client), &client))
    }
}

/// What approving the bunker connection grants a client that names no
/// permission. See the trust model in `bunker_server_config`. It must stay
/// the server's `connect_grant`: `NostrConnectInfo::granted_methods` is
/// computed from it, and a live grant that grew would be understated there.
const BUNKER_CONNECT_GRANT: Permission = Permission::GET_PUBLIC_KEY.union(Permission::SIGN_EVENT);

fn bunker_server_config(
    mobile: &KeepMobile,
    connect_secret: &str,
    pre_grants: Vec<PreGrantedApp>,
) -> Result<ServerConfig, KeepMobileError> {
    mobile.reload_kill_switch();
    Ok(ServerConfig {
        rate_limit: Some(RateLimitConfig::default()),
        expected_secret: Some(connect_secret.to_owned()),
        pre_grants,
        // Approving the bunker connection (the secret in the bunker URL
        // is the grant) must let the client sign, mirroring the
        // always-on bunker in keep-web. Without this the client only
        // gets get_public_key and every sign_event is denied — the
        // client logs in but its signed-request calls all fail.
        //
        // TRUST MODEL: this connect grant authorizes signing, but
        // NIP-98 (kind 27235) is NEVER auto-approved. Per #575 it always
        // falls through to the per-request approval prompt and is never
        // remembered (see `bunker_connect_auto_approve_kinds`, now
        // empty), so a shared connect secret cannot silently mint NIP-98
        // HTTP-auth tokens. The connect secret is still a shared bearer
        // credential for non-NIP-98 signing; a per-app/URL-method
        // allowlist is follow-up work.
        connect_grant: BUNKER_CONNECT_GRANT,
        auto_approve_kinds: bunker_auto_approve_kinds(),
        connect_auto_approve_kinds: bunker_connect_auto_approve_kinds(),
        // Enforce the SPKI pin inside the handshake of the socket that
        // carries remote-signing traffic, not only on the
        // `verify_and_pin_relays` probe a start runs. Read-only: the live
        // handshake never records a pin, so a bunker reconnect cannot
        // write trust into the pin store.
        tls_pinning: Some(mobile.live_pinning()?),
        // The handler checks this before every sign and every encrypt or
        // decrypt. A 1-of-1 bunker signs locally and never reaches the FROST
        // hook that also checks the switch.
        kill_switch: Some(Arc::clone(&mobile.kill_switch)),
        ..ServerConfig::default()
    })
}

/// Global event kinds the bunker signs without a per-request prompt for any
/// client. Kept to the safe engine default (kind 7 reactions) only. NIP-98 is
/// NOT global; see `bunker_connect_auto_approve_kinds`.
fn bunker_auto_approve_kinds() -> std::collections::HashSet<Kind> {
    std::collections::HashSet::from([Kind::Reaction])
}

/// Event kinds auto-approved per-app for each client that completes the connect
/// handshake, scoped to that client's pubkey instead of granted globally.
///
/// **Empty by default as of #575.** Previously this returned `{NIP98_HTTP_AUTH}`
/// so web clients such as nostr-tools' `BunkerSigner` (which signs a fresh NIP-98
/// event per HTTP call) would not be blocked by a 60s-per-request prompt. That
/// silent grant turned the bunker URL + connect secret into an HTTP-auth bearer
/// credential: anyone holding it could mint NIP-98 tokens authenticating as the
/// user to any URL/method with no prompt. Per-app scoping does not bound that
/// threat as long as the connect secret is reusable.
///
/// NIP-98 sign requests now fall through to the existing per-request approval
/// callback. The next step (mobile UI, tracked as a follow-up under #575) is to
/// extend the approval response with a remember-duration so the user can opt in
/// to "remember for 1 hour / 1 day / always" after seeing the first request,
/// matching Amber's UX without the silent-grant trade-off.
fn bunker_connect_auto_approve_kinds() -> std::collections::HashSet<Kind> {
    std::collections::HashSet::new()
}

/// What the grants of a bunker serving with `transport_secret` for
/// `group_pubkey` are tagged with: its bunker pubkey and the group, both hex.
/// A grant is for the identity it was approved under, through the bunker key
/// it was approved on.
pub(crate) fn grant_scope(
    transport_secret: &[u8; 32],
    group_pubkey: &[u8; 32],
) -> Result<String, KeepMobileError> {
    let transport = nostr_sdk::SecretKey::from_slice(transport_secret)
        .map(|key| nostr_sdk::Keys::new(key).public_key().to_hex())
        .map_err(|e| KeepMobileError::InitializationFailed { msg: e.to_string() })?;
    Ok(format!("{transport}:{}", hex::encode(group_pubkey)))
}

/// Decodes a persisted transport secret, returning `None` when the stored value
/// is malformed, the wrong length, or not a valid secp256k1 scalar (zero or
/// `>=` the curve order). The value is persisted and reused on every start, so a
/// corrupt-but-32-byte hex string would otherwise be cached forever and brick
/// the bunker permanently; rejecting it here lets `load_or_create_bunker_keys`
/// regenerate and self-heal. The decoded buffer is zeroized on drop.
pub(crate) fn decode_transport_secret(hex_str: &str) -> Option<Zeroizing<[u8; 32]>> {
    let decoded = Zeroizing::new(hex::decode(hex_str).ok()?);
    let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(decoded.as_slice().try_into().ok()?);
    nostr_sdk::secp256k1::SecretKey::from_slice(bytes.as_slice())
        .map(|mut k| k.non_secure_erase())
        .ok()?;
    Some(bytes)
}

/// The clients `authorized_clients` lists. Entries are parsed rather than
/// compared as text, so one an older install stored in another case still
/// matches, and one that does not parse names no client.
fn listed_clients(mobile: &KeepMobile, group: &str) -> Result<HashSet<PublicKey>, KeepMobileError> {
    with_bunker_config(mobile, group, |stored| Ok(listed_in(stored)))
}

/// `clients` with one entry for each distinct key, the first of each kept
/// as written, so the list is counted and added to in one form. An entry
/// that does not parse is kept once, as written.
pub(crate) fn distinct_clients(clients: &[String]) -> Vec<String> {
    let mut keys = HashSet::new();
    let mut others = HashSet::new();
    clients
        .iter()
        .filter(|c| match PublicKey::parse(c) {
            Ok(pk) => keys.insert(pk),
            Err(_) => others.insert(c.as_str()),
        })
        .cloned()
        .collect()
}

/// The clients `stored` lists, parsed as [`listed_clients`] parses them.
fn listed_in(stored: &crate::persistence::StoredBunkerConfig) -> HashSet<PublicKey> {
    stored
        .authorized_clients
        .iter()
        .filter_map(|c| PublicKey::parse(c).ok())
        .collect()
}

/// How many times a rollback's writes are tried before it is left for a
/// start or the next accept of the client to finish.
const ROLLBACK_ATTEMPTS: usize = 3;

/// Rolls back an unsettled listing of `client`: drops its stored grants and
/// unlists it, and clears its mark and lets go of its listing only once both
/// are written. The unlist is written even if the grants could not be
/// dropped, and a write that fails is tried again, so a failed accept leaves
/// no listing behind unless storage keeps refusing. Both are written in one
/// section under the bunker config lock then the relay config lock, and
/// only while the client is still marked unsettled, so a pairing that took
/// the listing over, which clears the mark under the same two, is left
/// alone. With no record stored, as once its account is deleted, nothing
/// is written and only the listing goes. Callers hold the start lock and own
/// the listing.
fn roll_back_listing(
    mobile: &KeepMobile,
    group: &str,
    client: &PublicKey,
) -> Result<(), KeepMobileError> {
    let mut result = Ok(());
    for _ in 0..ROLLBACK_ATTEMPTS {
        result = roll_back_listing_once(mobile, group, client);
        if result.is_ok() {
            break;
        }
    }
    result?;
    mobile
        .nostrconnect_listings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(group.to_owned(), *client));
    Ok(())
}

fn roll_back_listing_once(
    mobile: &KeepMobile,
    group: &str,
    client: &PublicKey,
) -> Result<(), KeepMobileError> {
    with_bunker_config(mobile, group, |stored| {
        match mobile
            .storage
            .load_share_by_key(crate::bunker_config_key(group))
        {
            Ok(data) => drop(Zeroizing::new(data)),
            Err(KeepMobileError::StorageNotFound) => return Ok(()),
            Err(e) => return Err(e),
        }
        // A rollback here, in flight or unfinished, still owns the listing
        // while its entry stands, since a pairing that takes a listing over
        // removes the entry under these locks. So it rolls back even once
        // the mark is gone, as when the accept's write that cleared it
        // landed but reported failure.
        let rolling_back = mobile
            .nostrconnect_listings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(group.to_owned(), *client))
            .is_some_and(|l| l.state != ListingState::Accepting);
        if !rolling_back
            && !stored
                .unsettled_nostrconnect
                .iter()
                .any(|c| PublicKey::from_hex(c).ok() == Some(*client))
        {
            return Ok(());
        }
        let _relays = mobile
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let forgot =
            mobile.retain_bunker_permissions_locked(group, |pk| pk.is_none_or(|pk| pk != client));
        let (listed, relays) = (
            stored.authorized_clients.len(),
            stored.nostrconnect_relays.len(),
        );
        stored
            .authorized_clients
            .retain(|c| PublicKey::parse(c).ok() != Some(*client));
        stored
            .nostrconnect_relays
            .retain(|c, _| PublicKey::from_hex(c).ok() != Some(*client));
        stored.retain_metadata(|c| c != client);
        if stored.authorized_clients.len() != listed || stored.nostrconnect_relays.len() != relays {
            stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
        }
        if forgot.is_ok() {
            stored
                .unsettled_nostrconnect
                .retain(|c| PublicKey::from_hex(c).ok() != Some(*client));
        }
        crate::persistence::persist_bunker_config(
            &mobile.storage,
            &crate::bunker_config_key(group),
            stored,
        )?;
        forgot
    })
}

/// The part of `BunkerHandler::unauthorize` that needs the start lock, which
/// callers hold: while `listing` is still the client's and rolling back, the
/// client is revoked on any server started since it was accepted on
/// `accepted_on`, and its listing rolled back. A rollback that cannot finish
/// is left for a start or the next accept of the client.
fn finish_rollback(
    mobile: &KeepMobile,
    group: &str,
    accepted_on: &SignerHandler,
    client: &PublicKey,
    listing: u64,
) {
    let rolling_back = NostrconnectListing {
        id: listing,
        state: ListingState::RollingBack,
    };
    let key = (group.to_owned(), *client);
    let listings = || {
        mobile
            .nostrconnect_listings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
    if listings().get(&key) != Some(&rolling_back) {
        return;
    }
    let replacement = mobile
        .live_bunker
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|live| live.group == group)
        .and_then(|live| live.handler.upgrade())
        .filter(|live| !std::ptr::eq(live.as_ref(), accepted_on));
    if let Some(replacement) = replacement {
        mobile.runtime.block_on(replacement.revoke_client(client));
    }
    if let Err(e) = roll_back_listing(mobile, group, client) {
        if let Some(owned) = listings().get_mut(&key).filter(|l| l.id == listing) {
            owned.state = ListingState::Unfinished;
        }
        tracing::warn!(error = %e, "the rollback of a failed nostrconnect accept is unfinished; its client is not restored");
    }
}

/// Replaces the connect secret, and the transport secret too when
/// `transport`, zeroizing the ones replaced.
fn renew_bunker_secrets(
    stored: &mut crate::persistence::StoredBunkerConfig,
    transport: bool,
) -> Result<(), KeepMobileError> {
    let connect = Zeroizing::new(keep_core::crypto::try_random_bytes::<16>()?);
    let transport_secret = if transport {
        Some(Zeroizing::new(keep_core::crypto::try_random_bytes::<32>()?))
    } else {
        None
    };
    if let Some(secret) = transport_secret {
        if let Some(old) = stored.transport_secret.as_mut() {
            old.zeroize();
        }
        stored.transport_secret = Some(hex::encode(&secret[..]));
    }
    if let Some(old) = stored.connect_secret.as_mut() {
        old.zeroize();
    }
    stored.connect_secret = Some(hex::encode(&connect[..]));
    Ok(())
}

/// Unlists `client`, with what was kept for it, and marks its revoke pending
/// until its grants are dropped.
fn unlist_client(stored: &mut crate::persistence::StoredBunkerConfig, client: &PublicKey) {
    stored
        .authorized_clients
        .retain(|c| PublicKey::parse(c).ok() != Some(*client));
    stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
    // The pending mark covers its grants from here, and with the listing
    // dropped no rollback would clear this one.
    stored
        .unsettled_nostrconnect
        .retain(|c| PublicKey::from_hex(c).ok() != Some(*client));
    stored
        .nostrconnect_relays
        .retain(|c, _| PublicKey::from_hex(c).ok() != Some(*client));
    stored.retain_metadata(|c| c != client);
    let hex = client.to_hex();
    if !stored.pending_revokes.contains(&hex) {
        stored.pending_revokes.push(hex);
    }
}

/// Unlists `targets` as revoking them does.
fn unlist_targets(stored: &mut crate::persistence::StoredBunkerConfig, targets: &RevokeTargets) {
    match targets {
        RevokeTargets::All => clear_all_clients(stored),
        RevokeTargets::Clients(clients) => {
            for client in clients.iter().filter_map(|c| PublicKey::from_hex(c).ok()) {
                unlist_client(stored, &client);
            }
        }
    }
}

/// Unlists every client, with what was kept for each, and marks the revoke
/// of all of them pending until their grants are dropped.
fn clear_all_clients(stored: &mut crate::persistence::StoredBunkerConfig) {
    stored.authorized_clients.clear();
    stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
    stored.unsettled_nostrconnect.clear();
    stored.nostrconnect_relays.clear();
    stored.client_metadata.clear();
    stored.pending_revoke_all = true;
}

/// Runs `f` on `group`'s stored bunker config under its lock, once the
/// device-wide record from before per-account state is moved. Refused while
/// that move blocks `group`, since a write here first would keep the record
/// from ever reaching its account.
pub(crate) fn with_bunker_config<T>(
    mobile: &KeepMobile,
    group: &str,
    f: impl FnOnce(&mut crate::persistence::StoredBunkerConfig) -> Result<T, KeepMobileError>,
) -> Result<T, KeepMobileError> {
    let _guard = mobile
        .bunker_config_lock
        .lock()
        .map_err(|_| KeepMobileError::StorageError {
            msg: "bunker config lock poisoned".into(),
        })?;
    mobile.migrate_bunker_config(group)?;
    mobile.finish_pending_erases_locked();

    let mut stored =
        crate::persistence::load_bunker_config(&mobile.storage, &crate::bunker_config_key(group))?
            .unwrap_or_default();

    // Zeroize the plaintext secrets `stored` holds on every exit path, the
    // loaded ones or those `f` put in their place, since
    // `StoredBunkerConfig` is not `ZeroizeOnDrop`. A secret `f` replaces is
    // its to zeroize, as `renew_bunker_secrets` does.
    let result = f(&mut stored);

    if let Some(s) = stored.transport_secret.as_mut() {
        s.zeroize();
    }
    if let Some(s) = stored.connect_secret.as_mut() {
        s.zeroize();
    }
    result
}

/// `BunkerTurnedOff` unless `group`'s own stored config turns its bunker on,
/// once the device-wide record from before per-account state is moved, and
/// `BunkerLegacyMarksPending` while marks from before accounts may not be in
/// force for it, or `BunkerLegacyMarksUnreadable` while their plan does not
/// load. Callers hold the start lock, which an adoption holds while
/// it writes its plan, so no plan is written between this and the publish.
fn refuse_start_of(mobile: &KeepMobile, group: &str) -> Result<(), KeepMobileError> {
    if !with_bunker_config(mobile, group, |stored| Ok(stored.enabled))? {
        return Err(KeepMobileError::BunkerTurnedOff);
    }
    mobile.refuse_legacy_marks_pending(group)
}

/// Clears every pending revoke once a serving bunker has persisted its whole
/// grant set, which replaced whatever grants those revokes left on disk. A
/// revoke stops the server before it writes its mark, so checking `serving`
/// under the bunker config lock never clears a mark written after the persist.
/// Marks stay when the bunker no longer serves or the clear cannot be
/// written, which is logged. Returns whether no mark left covers a client of
/// `saved`, the grant set just persisted: a revoke of every client covers
/// them all.
fn clear_pending_revokes(
    mobile: &KeepMobile,
    group: &str,
    saved: &HashSet<PublicKey>,
    serving: impl FnOnce() -> bool,
) -> Result<bool, KeepMobileError> {
    with_bunker_config(mobile, group, |stored| {
        if !stored.pending_revoke_all && stored.pending_revokes.is_empty() {
            return Ok(true);
        }
        let uncovered = !stored.pending_revoke_all
            && !stored
                .pending_revokes
                .iter()
                .filter_map(|c| PublicKey::from_hex(c).ok())
                .any(|c| saved.contains(&c));
        if !serving() {
            return Ok(uncovered);
        }
        stored.pending_revoke_all = false;
        stored.pending_revokes.clear();
        if let Err(e) = crate::persistence::persist_bunker_config(
            &mobile.storage,
            &crate::bunker_config_key(group),
            stored,
        ) {
            tracing::warn!(error = %e, "failed to clear finished revokes");
            return Ok(uncovered);
        }
        Ok(true)
    })
}

/// The side of the revoke record kept only for this process.
#[derive(Default)]
pub(crate) struct RevokeRetries {
    /// Moved for a group by every revoke written ahead for it and by an
    /// erase of its state, so a start or a revoke clears only what was owed
    /// when it read the record.
    generations: HashMap<String, u64>,
    /// By group, the targets of revokes that failed after the record did not
    /// take them.
    unsaved: HashMap<String, RevokeTargets>,
}

impl RevokeRetries {
    fn advance(&mut self, group: &str) -> u64 {
        let generation = self.generations.entry(group.to_owned()).or_default();
        *generation = generation.wrapping_add(1);
        *generation
    }

    fn generation(&self, group: &str) -> u64 {
        self.generations.get(group).copied().unwrap_or_default()
    }

    fn hold(&mut self, group: &str, targets: &RevokeTargets) {
        self.unsaved
            .entry(group.to_owned())
            .and_modify(|owed| owed.add(targets))
            .or_insert_with(|| targets.clone());
    }
}

impl KeepMobile {
    fn bunker_config_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn revoke_retries(&self) -> std::sync::MutexGuard<'_, RevokeRetries> {
        self.revoke_retries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The revoke record, which callers never write over when it cannot be
    /// read or parsed. Callers hold `bunker_config_lock`.
    fn load_owed_record(&self) -> Result<BTreeMap<String, RevokeTargets>, KeepMobileError> {
        crate::persistence::load_revoke_targets(&self.storage, crate::BUNKER_REVOKE_PENDING_KEY)?
            .ok_or_else(|| KeepMobileError::StorageError {
                msg: "The bunker revokes still owed cannot be parsed".into(),
            })
    }

    fn persist_owed_record(
        &self,
        pending: &BTreeMap<String, RevokeTargets>,
    ) -> Result<(), KeepMobileError> {
        crate::persistence::persist_revoke_targets(
            &self.storage,
            crate::BUNKER_REVOKE_PENDING_KEY,
            pending,
        )
    }

    /// Records `targets` as owed to `group` before a revoke of them runs.
    /// Returns the generation that names this write and whether the record
    /// took it.
    pub(crate) fn write_revoke_ahead(&self, group: &str, targets: &RevokeTargets) -> (u64, bool) {
        let _bunker = self.bunker_config_guard();
        let generation = self.revoke_retries().advance(group);
        let saved = self.load_owed_record().and_then(|mut pending| {
            pending
                .entry(group.to_owned())
                .and_modify(|owed| owed.add(targets))
                .or_insert_with(|| targets.clone());
            self.persist_owed_record(&pending)
        });
        if let Err(e) = &saved {
            tracing::warn!(error = %e, "a revoke could not be recorded before it runs, so if it fails only this process holds it for the next start");
        }
        (generation, saved.is_ok())
    }

    /// Settles a revoke written ahead at `generation`. One that `revoked`
    /// leaves the record and this process unless another revoke was written
    /// ahead for `group` since. One that failed is held for this process
    /// when the record did not take it, and past this process only the
    /// rotation its revoke made holds it, as `revoke_client` describes.
    pub(crate) fn settle_revoke_ahead(
        &self,
        group: &str,
        targets: &RevokeTargets,
        generation: u64,
        saved: bool,
        revoked: bool,
    ) {
        let _bunker = self.bunker_config_guard();
        let mut retries = self.revoke_retries();
        if !revoked {
            if !saved {
                retries.hold(group, targets);
            }
            return;
        }
        if retries.generation(group) != generation {
            return;
        }
        if let Some(owed) = retries.unsaved.get_mut(group) {
            if !owed.remove(targets) {
                retries.unsaved.remove(group);
            }
        }
        drop(retries);
        let cleared = self.load_owed_record().and_then(|mut pending| {
            let Some(owed) = pending.get_mut(group) else {
                return Ok(());
            };
            if !owed.remove(targets) {
                pending.remove(group);
            }
            self.persist_owed_record(&pending)
        });
        if let Err(e) = cleared {
            tracing::warn!(error = %e, "a finished revoke is still recorded and the next start applies it again");
        }
    }

    /// What `group` is owed, by the record and this process, and the
    /// generation a start clears it under. A record that cannot be read or
    /// parsed refuses the start with `BunkerRevokesUnreadable` until it reads
    /// again or `reset_unreadable_bunker_revokes` replaces it.
    pub(crate) fn owed_revokes(
        &self,
        group: &str,
    ) -> Result<(Option<RevokeTargets>, u64), KeepMobileError> {
        let _bunker = self.bunker_config_guard();
        let mut owed = self
            .load_owed_record()
            .map_err(|e| {
                tracing::warn!(error = %e, "refusing a bunker start: the revokes still owed cannot be read");
                KeepMobileError::BunkerRevokesUnreadable
            })?
            .remove(group);
        let retries = self.revoke_retries();
        if let Some(unsaved) = retries.unsaved.get(group) {
            match owed.as_mut() {
                Some(owed) => owed.add(unsaved),
                None => owed = Some(unsaved.clone()),
            }
        }
        Ok((owed, retries.generation(group)))
    }

    /// Clears what `group` is owed once a start applied what it read at
    /// `generation`. `false`, clearing nothing, when a revoke was written
    /// ahead for it since.
    pub(crate) fn clear_owed_revokes(
        &self,
        group: &str,
        generation: u64,
    ) -> Result<bool, KeepMobileError> {
        let _bunker = self.bunker_config_guard();
        if self.revoke_retries().generation(group) != generation {
            return Ok(false);
        }
        let mut pending = self.load_owed_record()?;
        if pending.remove(group).is_some() {
            self.persist_owed_record(&pending)?;
        }
        self.revoke_retries().unsaved.remove(group);
        Ok(true)
    }

    /// Drops what `group` is owed, as its clients and keys are erased. A
    /// record that cannot be read or written keeps it, which only revokes
    /// again at the first start of the account imported again. Callers hold
    /// `bunker_config_lock`.
    pub(crate) fn drop_owed_revokes_locked(&self, group: &str) {
        let mut retries = self.revoke_retries();
        retries.advance(group);
        retries.unsaved.remove(group);
        drop(retries);
        let dropped = self.load_owed_record().and_then(|mut pending| {
            if pending.remove(group).is_none() {
                return Ok(());
            }
            self.persist_owed_record(&pending)
        });
        if let Err(e) = dropped {
            tracing::warn!(error = %e, "the revokes an erased account still owed are left recorded");
        }
    }

    /// For `reset_unreadable_bunker_revokes`, replaces a revoke record that
    /// is stored but will not load or parse with a revoke of every client
    /// for every account held or set aside. `StorageNotFound` when none is
    /// stored and `InvalidInput` when it loads, writing nothing, as with an
    /// error reading the accounts held.
    pub(crate) fn reset_unreadable_revoke_record(&self) -> Result<(), KeepMobileError> {
        let _bunker = self.bunker_config_guard();
        match crate::persistence::load_revoke_targets(
            &self.storage,
            crate::BUNKER_REVOKE_PENDING_KEY,
        ) {
            Ok(Some(pending)) if pending.is_empty() => {
                return Err(KeepMobileError::StorageNotFound)
            }
            Ok(Some(_)) => {
                return Err(KeepMobileError::InvalidInput {
                    msg: "The bunker revokes still owed load, and a start applies them".into(),
                })
            }
            Ok(None) | Err(_) => {}
        }
        let pending: BTreeMap<String, RevokeTargets> = self
            .every_bunker_account()?
            .into_iter()
            .map(|group| (group, RevokeTargets::All))
            .collect();
        tracing::warn!("resetting the bunker revokes still owed that cannot be read: every account revokes every client at its next start");
        self.persist_owed_record(&pending)?;
        let mut retries = self.revoke_retries();
        for group in pending.keys() {
            retries.advance(group);
        }
        Ok(())
    }
}

/// Loads the persisted bunker transport key + connect secret, generating and
/// persisting fresh values on first start (or when absent/corrupt). The
/// bunker:// pubkey is derived from the transport key and the URL embeds the
/// connect secret, so reusing the persisted values keeps the bunker URL stable
/// across service restarts — saved client sessions (readstr and the like) keep
/// receiving responses after a reboot or off/on toggle. The secrets live in the
/// same SQLCipher-backed SecureStorage as the FROST share material.
///
/// `generation` is the `live_generation` the start captured before it read
/// the node. A teardown since, as a share delete makes before it erases the
/// share's bunker state under the same lock, refuses with
/// `BunkerNotRunning` and writes nothing, so a start racing the delete never
/// writes keys back for the deleted share.
fn load_or_create_bunker_keys(
    mobile: &KeepMobile,
    group: &str,
    generation: u64,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<String>), KeepMobileError> {
    // Under the config lock for the whole load-modify-store, against
    // `save_bunker_config`, which performs the same read-modify-write on this
    // record. Without the lock a config save that read a stale snapshot
    // (transport_secret: None) could overwrite the keys generated and
    // persisted here, rotating the bunker URL and breaking already-paired
    // clients, the failure this code prevents. `with_bunker_config` clears
    // the plaintext hex copies in the record once it is done.
    with_bunker_config(mobile, group, |stored| {
        if *mobile.live_generation.borrow() != generation {
            return Err(KeepMobileError::BunkerNotRunning);
        }
        let mut dirty = false;

        let transport_secret = match stored
            .transport_secret
            .as_deref()
            .and_then(decode_transport_secret)
        {
            Some(bytes) => bytes,
            None => {
                let bytes = Zeroizing::new(keep_core::crypto::try_random_bytes::<32>()?);
                stored.transport_secret = Some(hex::encode(&bytes[..]));
                dirty = true;
                bytes
            }
        };

        let connect_secret = match stored.connect_secret.as_deref() {
            Some(secret) if !secret.is_empty() => Zeroizing::new(secret.to_owned()),
            _ => {
                let secret =
                    Zeroizing::new(hex::encode(keep_core::crypto::try_random_bytes::<16>()?));
                stored.connect_secret = Some(secret.as_str().to_owned());
                dirty = true;
                secret
            }
        };

        if dirty {
            crate::persistence::persist_bunker_config(
                &mobile.storage,
                &crate::bunker_config_key(group),
                stored,
            )?;
        }

        Ok((transport_secret, connect_secret))
    })
}

/// What `BunkerHandler::old_settings_discard_plan` found.
enum OldSettingsDiscardPlan {
    /// The record is discarded for this account, with nothing probed.
    ForAccount(String),
    /// Refused before anything is probed.
    Refused(BunkerDiscardRefusal),
    /// No account active, nothing held and at most one share set aside, the
    /// keys as listed.
    NoAccount { set_aside: Vec<String> },
}

impl BunkerHandler {
    /// What `discard_unreadable_bunker_record` and
    /// `old_settings_discard_probe_target` find for `account`, with the share
    /// locks held. A named account, or the account active, is the account the
    /// record is discarded for. With no account active it is refused unless no
    /// account is held and at most one share is set aside, so the record can
    /// belong to no other account and to none that can still be selected.
    /// The pointer is not consulted then: with nothing held it names that
    /// share or no account, and when it will not read, is malformed or names
    /// an account that is gone, only adding a share replaces it, so refusing
    /// on it would hold the record back until then.
    fn old_settings_discard_plan(
        &self,
        account: Option<&str>,
    ) -> Result<OldSettingsDiscardPlan, KeepMobileError> {
        let pointed = match account {
            Some(account) => {
                return Ok(OldSettingsDiscardPlan::ForAccount(
                    self.mobile.require_bunker_group(Some(account))?,
                ))
            }
            None => match self.mobile.resolve_bunker_account() {
                Ok(crate::BunkerAccount::Held(group)) => {
                    return Ok(OldSettingsDiscardPlan::ForAccount(group))
                }
                pointed => pointed,
            },
        };
        if !self.mobile.read_held_groups_with_legacy()?.is_empty() {
            return Ok(OldSettingsDiscardPlan::Refused(match pointed? {
                crate::BunkerAccount::SetAside(_) => BunkerDiscardRefusal::ActiveShareSetAside,
                _ => BunkerDiscardRefusal::OtherAccountHeld,
            }));
        }
        let set_aside = self.mobile.list_quarantined_shares()?;
        let distinct: HashSet<String> = set_aside
            .iter()
            .map(|key| key.to_ascii_lowercase())
            .collect();
        if distinct.len() > 1 {
            return Ok(OldSettingsDiscardPlan::Refused(
                BunkerDiscardRefusal::OtherShareSetAside,
            ));
        }
        Ok(OldSettingsDiscardPlan::NoAccount { set_aside })
    }

    /// For `discard_unreadable_bunker_record` with no account active and at
    /// most one share set aside: the record may be that share's own, so it
    /// goes only once that share is confirmed lost. `expected` must name it,
    /// and must be `None` only while none is set aside, or this is refused
    /// before the probe, since the platform's probe cipher is for the share
    /// it named. One that still loads is restored and its account used
    /// instead.
    fn refuse_unless_set_aside_lost(
        &self,
        set_aside: &[String],
        expected: Option<&str>,
    ) -> Result<(), KeepMobileError> {
        let refused = |reason| Err(KeepMobileError::BunkerDiscardRefused { reason });
        if set_aside
            .iter()
            .any(|key| !expected.is_some_and(|expected| key.eq_ignore_ascii_case(expected)))
        {
            return refused(BunkerDiscardRefusal::SetAsideShareChanged);
        }
        for key in set_aside {
            match self.mobile.probe_share(key) {
                crate::storage::ShareProbe::Lost => {}
                crate::storage::ShareProbe::Loads { data } => {
                    drop(Zeroizing::new(data));
                    return refused(BunkerDiscardRefusal::RestoreSetAsideFirst);
                }
                crate::storage::ShareProbe::Unknown => {
                    return refused(BunkerDiscardRefusal::SetAsideShareUnchecked);
                }
            }
        }
        Ok(())
    }

    /// `adopt_legacy_bunker_marks` with the share locks and the start lock
    /// held.
    fn adopt_legacy_marks_locked(
        &self,
        marks: LegacyBunkerMarks,
    ) -> Result<LegacyMarkAdoption, KeepMobileError> {
        let mut plan = match self.mobile.legacy_marks_plan_or_widened()? {
            Some(plan) => plan,
            None => {
                let groups = self.mobile.legacy_mark_targets()?;
                if groups.is_empty() || !(marks.revoke_all || marks.rotate) {
                    self.mobile.clear_legacy_bunker_owner()?;
                    return Ok(LegacyMarkAdoption::NothingToApply);
                }
                let plan = crate::persistence::StoredLegacyMarks {
                    revoke_all: marks.revoke_all,
                    rotate: marks.rotate,
                    groups,
                };
                self.mobile.persist_legacy_marks_plan(&plan)?;
                plan
            }
        };
        // Forgotten on every call while a plan is left, so one stored before
        // a crash is not followed by a second plan from the owner.
        self.mobile.clear_legacy_bunker_owner()?;
        if plan
            .groups
            .iter()
            .any(|group| self.live_handler(group).is_some())
        {
            self.stop_serving();
            if plan.revoke_all {
                for group in &plan.groups {
                    if let Some(handler) = self.live_handler(group) {
                        self.mobile
                            .runtime
                            .block_on(async { handler.revoke_all_clients().await });
                    }
                }
            }
        }
        let clears = plan.rotate || plan.revoke_all;
        let mut accounts = Vec::new();
        let mut failed = Vec::new();
        for group in plan.groups.clone() {
            let written = match self.mobile.legacy_mark_writes_to(&group) {
                Ok(true) => self.with_bunker_config(&group, |stored| {
                    renew_bunker_secrets(stored, clears)?;
                    // An owed rotation clears the clients as a rotation here
                    // does.
                    if clears {
                        clear_all_clients(stored);
                    }
                    crate::persistence::persist_bunker_config(
                        &self.mobile.storage,
                        &crate::bunker_config_key(&group),
                        stored,
                    )
                }),
                // Gone, with no state left to mark or its state left to erase.
                Ok(false) => {
                    plan.groups.retain(|g| *g != group);
                    self.mobile.persist_legacy_marks_plan(&plan)?;
                    continue;
                }
                Err(e) => Err(e),
            };
            if let Err(e) = written {
                tracing::warn!(error = %e, "the bunker marks from before accounts are not applied to an account yet");
                failed.push(group);
                continue;
            }
            if clears {
                self.finish_clearing_clients(&group);
            }
            plan.groups.retain(|g| *g != group);
            self.mobile.persist_legacy_marks_plan(&plan)?;
            accounts.push(group);
        }
        Ok(LegacyMarkAdoption::Applied { accounts, failed })
    }

    /// The group of the node a start would serve, `None` with no node and
    /// no account named, refused unless its bunker is turned on. With `expected`, refused too unless the node is built
    /// on it and it is the active account, all read without moving the
    /// device-wide record from before per-account state, so that refusal
    /// writes nothing. Then, once that record is moved as any access moves
    /// it, the account's own setting decides, whatever the start named.
    async fn check_start_account(
        &self,
        expected: Option<&str>,
    ) -> Result<Option<String>, KeepMobileError> {
        let node_group = self
            .mobile
            .node
            .read()
            .await
            .as_ref()
            .map(|node| hex::encode(node.share_package().metadata.group_pubkey));
        let Some(node_group) = node_group else {
            // Left to the start's own read of the node, after the proxy and
            // relay checks a start with no node reports first.
            return match expected {
                Some(_) => Err(KeepMobileError::NotInitialized),
                None => Ok(None),
            };
        };
        if expected.is_some_and(|expected| expected != node_group)
            || self.mobile.active_bunker_group()?.as_deref() != Some(node_group.as_str())
        {
            return Err(KeepMobileError::BunkerConfigChanged);
        }
        if expected.is_some() && !self.stored_bunker_enabled(&node_group)? {
            return Err(KeepMobileError::BunkerTurnedOff);
        }
        refuse_start_of(&self.mobile, &node_group)?;
        Ok(Some(node_group))
    }

    /// Whether `group`'s stored bunker config is turned on, read without
    /// moving the device-wide record from before per-account state. While
    /// that record is there, it answers only when the move's owner rule
    /// names `group`, and one whose owner cannot be told is never reported
    /// turned on: a scope that cannot be read is the
    /// `BunkerLegacyRecordUnreadable` the move would raise.
    fn stored_bunker_enabled(&self, group: &str) -> Result<bool, KeepMobileError> {
        let storage = &self.mobile.storage;
        let _bunker = self
            .mobile
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut stored) =
            crate::persistence::load_bunker_config(storage, &crate::bunker_config_key(group))?
        {
            for secret in [
                stored.transport_secret.as_mut(),
                stored.connect_secret.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                secret.zeroize();
            }
            return Ok(stored.enabled);
        }
        // Classified as the move classifies it: one that will not load
        // waits, and one that does not parse is deleted by the move, which
        // leaves `group` with no record of its own.
        let data = match storage.load_share_by_key(crate::BUNKER_CONFIG_STORAGE_KEY.into()) {
            Ok(data) => Zeroizing::new(data),
            Err(KeepMobileError::StorageNotFound) => return Ok(false),
            Err(_) => return Err(KeepMobileError::BunkerLegacyRecordUnreadable),
        };
        let Ok(mut old) = serde_json::from_slice::<crate::persistence::StoredBunkerConfig>(&data)
        else {
            return Ok(false);
        };
        for secret in [old.transport_secret.as_mut(), old.connect_secret.as_mut()]
            .into_iter()
            .flatten()
        {
            secret.zeroize();
        }
        let owner = match old.migrated_to.as_deref() {
            Some(owner) => {
                crate::network::validate_hex_pubkey(owner)
                    .map_err(|_| KeepMobileError::BunkerLegacyRecordUnreadable)?;
                Some(owner.to_ascii_lowercase())
            }
            None => {
                let global =
                    crate::persistence::load_relay_config(storage, &crate::relay_config_key(None))
                        .map_err(|_| KeepMobileError::BunkerLegacyRecordUnreadable)?;
                self.mobile
                    .old_bunker_config_owner(global.as_ref())
                    .unwrap_or_default()
            }
        };
        if !old.enabled || owner.as_deref() != Some(group) {
            return Ok(false);
        }
        // Discarded by the move when `group` had its state erased while it
        // waited, and held back while that cannot be read.
        match self.mobile.disowned_groups() {
            Ok(disowned) => Ok(!disowned.iter().any(|g| g == group)),
            Err(_) => Err(KeepMobileError::BunkerLegacyRecordUnreadable),
        }
    }

    fn do_start_bunker(
        &self,
        relays: Vec<String>,
        callbacks: Arc<dyn BunkerCallbacks>,
        proxy: crate::ProxyChoice,
        account: Option<&str>,
    ) -> Result<(), KeepMobileError> {
        let account = account.map(str::to_ascii_lowercase);
        if relays.is_empty() {
            return Err(KeepMobileError::InvalidRelayUrl {
                msg: "At least one relay required".into(),
            });
        }

        for relay in &relays {
            validate_relay_url(relay)?;
        }

        // Claimed before waiting on the start lock, so a stop made while this
        // start waits is recorded for it.
        {
            let mut lifecycle = self.lifecycle();
            if self
                .status
                .compare_exchange(
                    STATUS_STOPPED,
                    STATUS_STARTING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return Err(KeepMobileError::InitializationFailed {
                    msg: "Bunker already running or starting".into(),
                });
            }
            lifecycle.starting = true;
            lifecycle.stop_requested = false;
        }

        // Held for the whole start, so a revoke or rotation cannot fall between
        // reading the persisted grants and publishing the engine, and a
        // rotation's new keys are read by any start that waited on it.
        let _start_guard = self.start_guard();

        // Cert-pin the bunker relays before serving, matching do_initialize.
        // Held on the sync stack across the block_on (like do_initialize) so the
        // trust-on-first-use pin persist cannot race a concurrent cert-pin FFI
        // call. Lock order bunker_start_lock -> cert_pin_lock is acyclic: the
        // cert-pin FFI methods and init never take bunker_start_lock.
        let _cert_pins = self
            .mobile
            .cert_pin_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Before the node is read, so a teardown after this point stops the
        // server even if the node it read is the one torn down.
        let mut invalidated = self.mobile.live_generation.subscribe();
        let generation = *invalidated.borrow_and_update();
        let stored_proxy = matches!(proxy, crate::ProxyChoice::Stored);
        let log = Arc::clone(&callbacks);
        let mut cut_off = Vec::new();
        let result = self.mobile.runtime.block_on(async {
            // Before the relays are pinned, so a refused start pins nothing.
            let checked = self.check_start_account(account.as_deref()).await?;
            if let Some(checked) = checked.as_deref() {
                self.apply_owed_revokes(checked, &mut cut_off).await?;
            }
            // Read after the generation above, which a proxy change bumps, so
            // this start either sees the change or is stopped by it.
            let proxy = proxy.resolve(&self.mobile)?;
            let verified_relays = self.mobile.verify_and_pin_relays(&relays, proxy).await?;

            let node_guard = self.mobile.node.read().await;
            let node = node_guard.as_ref().ok_or(KeepMobileError::NotInitialized)?;

            // An imported nsec is a 1-of-1 FROST share; its single locally-held
            // share satisfies the threshold, so the bunker can sign locally
            // instead of dispatching a networked FROST session that no peer will
            // ever answer (which otherwise times out). Multi-share groups still
            // need the network to gather co-signers.
            //
            // The gate, the group pubkey, and the signer share all come from the
            // node's in-memory, decrypted-at-init copy (loaded while biometric
            // auth was available). Deriving the group pubkey from plaintext
            // storage metadata instead could disagree with the share FrostSigner
            // is built from and fail the bunker outright rather than fall back to
            // the network path. Note the in-memory metadata is not itself
            // cryptographically authenticated (ShareMetadata is stored plaintext
            // beside the AEAD ciphertext; only the key_package is integrity-
            // protected), but using it consistently keeps the gate and signer in
            // agreement. Re-decrypting from storage here would also fail: the
            // bunker auto-starts in a background service with no staged biometric
            // cipher, so the storage callback throws StorageException.
            let group_pubkey_bytes: [u8; 32] = node.share_package().metadata.group_pubkey;
            // Captured once: every write this server or an accept on it
            // makes goes to this group, whatever is active later.
            let group = hex::encode(group_pubkey_bytes);
            match checked.as_deref() {
                Some(checked) if checked != group => {
                    return Err(KeepMobileError::BunkerConfigChanged)
                }
                Some(_) => {}
                // A node installed since the check, checked here instead.
                None => {
                    refuse_start_of(&self.mobile, &group)?;
                    self.apply_owed_revokes(&group, &mut cut_off).await?;
                }
            }
            let local_complete = {
                let meta = &node.share_package().metadata;
                meta.threshold == 1 && meta.total_shares == 1
            };

            let (transport_secret, connect_secret) =
                load_or_create_bunker_keys(&self.mobile, &group, generation)?;
            let grant_scope = grant_scope(&transport_secret, &group_pubkey_bytes)?;

            // Restore persisted per-(app, kind) remember-grants so they survive a
            // bunker restart. The engine is the single source of truth for these
            // grants; they are durably mirrored to the relay config on every
            // grant/revoke via the `persist_permissions` callback below.
            let pre_grants = self.grants_to_restore(&group, &grant_scope)?;

            let config = bunker_server_config(&self.mobile, connect_secret.as_str(), pre_grants)?;

            let serving = Arc::new(AtomicBool::new(true));
            let server_callbacks = Some(Arc::new(CallbackBridge {
                approval_timeout: APPROVAL_TIMEOUT,
                generation,
                outstanding: Arc::new(AtomicUsize::new(0)),
                callbacks,
                mobile: Arc::clone(&self.mobile),
                grant_scope: grant_scope.clone(),
                serving: Arc::clone(&serving),
                group: group.clone(),
            }) as Arc<dyn ServerCallbacks>);

            let mut server = if local_complete {
                // Wrap the node's in-memory share in a FrostSigner for local
                // signing. The share is re-encrypted under an ephemeral data key
                // purely to satisfy the FrostSigner API; it never leaves the
                // process.
                let active_share = node.share_package();
                let data_key = keep_core::crypto::SecretKey::generate()
                    .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;
                let stored = keep_core::frost::StoredShare::encrypt(active_share, &data_key)
                    .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;
                let frost_signer = FrostSigner::new(group_pubkey_bytes, vec![stored], data_key)
                    .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;

                Server::new_frost_with_proxy(
                    frost_signer,
                    *transport_secret,
                    &verified_relays,
                    server_callbacks,
                    config,
                    proxy,
                )
                .await
                .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?
            } else {
                let network_signer =
                    NetworkFrostSigner::with_shared_node(group_pubkey_bytes, Arc::clone(node));

                Server::new_network_frost_with_proxy(
                    network_signer,
                    *transport_secret,
                    &verified_relays,
                    server_callbacks,
                    config,
                    proxy,
                )
                .await
                .map_err(|e| KeepMobileError::NetworkError { msg: e.to_string() })?
            };

            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            let grants = match self.publish_server(
                server.bunker_url(),
                &server.handler(),
                Arc::clone(&serving),
                generation,
                &group,
                shutdown_tx,
                Some(&group),
                &grant_scope,
            ) {
                Ok(grants) => grants,
                Err(e) => {
                    server.stop().await;
                    return Err(e);
                }
            };
            server.handler().replace_restored_grants(&grants).await;
            self.publish_relays(
                &server,
                proxy,
                stored_proxy,
                generation,
                &serving,
                &grant_scope,
                &group,
            );
            self.serve(server, shutdown_rx, invalidated, serving);
            let plan = match self.published_relays() {
                Some(live) => self.plan_rejoin(live).await,
                None => None,
            };

            Ok::<_, KeepMobileError>(plan)
        });
        // The node, the pins and the start lock are let go before the
        // clients' relays are probed and dialed.
        drop(_cert_pins);
        drop(_start_guard);
        for client in cut_off {
            log.on_log(BunkerLogEvent {
                app: client,
                action: REVOKED_FOR_OWED_REVOKE.into(),
                success: false,
                detail: Some(
                    "Revoked with every client because an earlier revoke could not finish. Pair it again with the new bunker URL.".into(),
                ),
            });
        }

        match result {
            Ok(plan) => {
                if let Some(plan) = plan {
                    self.rejoin_nostrconnect_clients(plan, probe_pinned_relay);
                }
                Ok(())
            }
            Err(e) => {
                let mut lifecycle = self.lifecycle();
                lifecycle.starting = false;
                lifecycle.stop_requested = false;
                self.set_status(STATUS_STOPPED);
                Err(e)
            }
        }
    }
}

async fn run_server(
    mut server: Server,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    stop: Arc<tokio::sync::Notify>,
    mut invalidated: tokio::sync::watch::Receiver<u64>,
    status: Arc<AtomicU8>,
    serving: Arc<AtomicBool>,
    relays: LiveRelaysSlot,
) {
    // Biased so a teardown is seen before more requests are drained, since
    // those that need no prompt would otherwise sign with the old share.
    tokio::select! {
        biased;
        // The share was deleted, switched or reloaded, or the relay pins
        // changed, so this server is signing with a share or trusting pins
        // that are no longer current. It stays stopped until the app starts a
        // new one.
        _ = invalidated.changed() => {
            server.stop().await;
            status.store(STATUS_STOPPED, Ordering::Release);
        }
        // Before `run` for the same reason: a stopped server must not sign one
        // more queued request, which a revoke made since could not reach.
        _ = shutdown_rx => {
            server.stop().await;
            status.store(STATUS_STOPPED, Ordering::Release);
        }
        // A later start replaced it.
        _ = stop.notified() => {
            server.stop().await;
            status.store(STATUS_STOPPED, Ordering::Release);
        }
        result = server.run() => {
            match result {
                Ok(()) => status.store(STATUS_STOPPED, Ordering::Release),
                Err(_) => status.store(STATUS_ERROR, Ordering::Release),
            };
        }
    }
    // However it stopped, including a handler dropped without `stop_bunker`.
    serving.store(false, Ordering::Release);
    // Its pool and transport key go with it, unless a later start replaced it.
    let mut relays = relays.lock().unwrap_or_else(|e| e.into_inner());
    if relays
        .as_ref()
        .is_some_and(|live| Arc::ptr_eq(&live.serving, &serving))
    {
        *relays = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::{load_bunker_config, persist_bunker_config, StoredBunkerConfig};
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use crate::KeepMobileError;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    /// A hook run once, on the first call for its key.
    type KeyHook = Mutex<Option<(String, Box<dyn FnOnce() + Send>)>>;

    fn run_hook(hook: &KeyHook, key: &str) {
        let hook = {
            let mut slot = hook.lock().unwrap();
            match slot.take() {
                Some((hooked, hook)) if hooked == key => Some(hook),
                other => {
                    *slot = other;
                    None
                }
            }
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    #[derive(Default)]
    struct MemStorage {
        data: Mutex<HashMap<String, Vec<u8>>>,
        /// A key whose writes fail, as a platform write can.
        fail_writes_to: Mutex<Option<String>>,
        /// Fails every write, whatever its key.
        fail_every_write: AtomicBool,
        /// A key and how many of its next writes fail.
        fail_next_writes_to: Mutex<Option<(String, usize)>>,
        /// A key and which of its next writes, counting from one, is stored
        /// and then reported as failed, as a platform write can be.
        lands_then_fails: Mutex<Option<(String, usize)>>,
        /// A key and how many of its next writes, `usize::MAX` for all, are
        /// read back in this process but reported failed and gone after
        /// `restart`, as a platform store that serves an uncommitted write
        /// from memory does.
        fails_until_restart: Mutex<Option<(String, usize)>>,
        /// What each key held before a write `fails_until_restart` kept.
        durable: Mutex<HashMap<String, Option<Vec<u8>>>>,
        /// Run at the start of every write, to observe state mid-write.
        on_write: Mutex<Option<Box<dyn Fn() + Send>>>,
        /// The active pointer once set. Until then it names `GROUP`.
        active: Mutex<Option<Option<String>>>,
        /// The active pointer cannot be read.
        pointer_unreadable: AtomicBool,
        /// Writes of the active pointer fail, as a platform commit can.
        fail_pointer_writes: AtomicBool,
        /// The groups whose shares are held, once set. Until then `GROUP`.
        held: Mutex<Option<Vec<String>>>,
        /// `get_active_share_key` answers as the Android store does: the
        /// pointer when it names a share held, else the only share held,
        /// while `read_active_share_key` reads the pointer as stored.
        infer_single: AtomicBool,
        /// `get_active_share_key` answers `None`, as a platform with no
        /// inference of its own may, leaving the core's fallback.
        get_none: AtomicBool,
        /// The groups set aside, which are neither listed nor held.
        quarantined: Mutex<Vec<String>>,
        /// A key whose record is there but will not load, as one that will
        /// not decrypt.
        unreadable: Mutex<Option<String>>,
        /// A key whose delete removes the record and then fails, as the
        /// platform's can.
        fail_deletes_to: Mutex<Option<String>>,
        /// Registry reads that succeed before `registry_faults` fail.
        registry_reads_before_fault: AtomicUsize,
        /// Registry reads that fail once those have passed.
        registry_faults: AtomicUsize,
        /// A key whose delete fails before it removes anything.
        fail_deletes_before: Mutex<Option<String>>,
        /// The group of the legacy single share, when one is stored.
        legacy: Mutex<Option<String>>,
        /// The legacy single share reports present, but its metadata does
        /// not read, as the platform's `has_share` answers on a fault.
        legacy_unreadable: AtomicBool,
        /// Run once, on the first load of its key.
        on_load: KeyHook,
        /// Run once, on the first delete of its key, before anything goes.
        before_delete: KeyHook,
        /// Run once, on the first delete of its key, after the record goes.
        on_delete: KeyHook,
        /// Run once, on the first listing of the shares set aside.
        on_quarantine_list: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        /// The shares set aside cannot be listed.
        quarantine_list_fails: AtomicBool,
        /// Set-aside groups whose probe finds the share still loads.
        restorable: Mutex<Vec<String>>,
        /// Set-aside groups whose probe cannot tell, as when the device was
        /// not authenticated.
        unchecked: Mutex<Vec<String>>,
    }

    impl MemStorage {
        /// Drops what writes `fails_until_restart` kept, as a process
        /// restart does.
        fn restart(&self) {
            let mut data = self.data.lock().unwrap();
            for (key, held) in self.durable.lock().unwrap().drain() {
                match held {
                    Some(held) => data.insert(key, held),
                    None => data.remove(&key),
                };
            }
        }

        fn corrupt(&self, key: &str) {
            *self.unreadable.lock().unwrap() = Some(key.to_owned());
        }

        fn held(&self) -> Vec<String> {
            self.held
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| vec![group()])
        }

        fn hold(&self, groups: &[&str]) {
            *self.held.lock().unwrap() = Some(groups.iter().map(|g| g.to_string()).collect());
        }

        fn pointer(&self) -> Option<String> {
            self.active
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Some(group()))
        }
    }

    fn group() -> String {
        hex::encode(GROUP)
    }

    /// `super::load_or_create_bunker_keys` for a start under the current
    /// generation.
    fn load_or_create_bunker_keys(
        mobile: &KeepMobile,
        group: &str,
    ) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<String>), KeepMobileError> {
        super::load_or_create_bunker_keys(mobile, group, *mobile.live_generation.borrow())
    }

    fn bunker_key() -> String {
        crate::bunker_config_key(&group())
    }

    impl SecureStorage for MemStorage {
        fn quarantine_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            let mut held = self.held();
            held.retain(|g| *g != key);
            *self.held.lock().unwrap() = Some(held);
            self.quarantined.lock().unwrap().push(key);
            Ok(())
        }
        fn restore_quarantined_share(&self, key: String) -> Result<(), KeepMobileError> {
            self.quarantined.lock().unwrap().retain(|g| *g != key);
            let mut held = self.held();
            held.push(key);
            *self.held.lock().unwrap() = Some(held);
            Ok(())
        }
        fn list_quarantined_share_keys(&self) -> Result<Vec<String>, KeepMobileError> {
            let hook = self.on_quarantine_list.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            if self.quarantine_list_fails.load(Ordering::Acquire) {
                return Err(KeepMobileError::StorageError {
                    msg: "the shares set aside cannot be listed".into(),
                });
            }
            Ok(self.quarantined.lock().unwrap().clone())
        }
        fn probe_share_by_key(
            &self,
            key: String,
        ) -> Result<crate::storage::ShareProbe, KeepMobileError> {
            if self.restorable.lock().unwrap().contains(&key) {
                return Ok(crate::storage::ShareProbe::Loads {
                    data: b"share".to_vec(),
                });
            }
            if self.unchecked.lock().unwrap().contains(&key) {
                return Ok(crate::storage::ShareProbe::Unknown);
            }
            Ok(if self.quarantined.lock().unwrap().contains(&key) {
                crate::storage::ShareProbe::Lost
            } else {
                crate::storage::ShareProbe::Unknown
            })
        }
        fn store_share(
            &self,
            _data: Vec<u8>,
            _metadata: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            unimplemented!()
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            unimplemented!()
        }
        fn has_share(&self) -> bool {
            self.legacy.lock().unwrap().is_some() || self.legacy_unreadable.load(Ordering::Acquire)
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            if self.legacy_unreadable.load(Ordering::Acquire) {
                return None;
            }
            self.legacy
                .lock()
                .unwrap()
                .as_ref()
                .map(|group| ShareMetadataInfo {
                    name: "legacy".into(),
                    identifier: 1,
                    threshold: 1,
                    total_shares: 1,
                    group_pubkey: hex::decode(group).unwrap(),
                    did_backup: false,
                })
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            *self.legacy.lock().unwrap() = None;
            self.legacy_unreadable.store(false, Ordering::Release);
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _metadata: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            if let Some(on_write) = self.on_write.lock().unwrap().as_ref() {
                on_write();
            }
            let failing_next = match self.fail_next_writes_to.lock().unwrap().as_mut() {
                Some((failing, left)) if *failing == key && *left > 0 => {
                    *left -= 1;
                    true
                }
                _ => false,
            };
            if failing_next
                || self.fail_every_write.load(Ordering::Acquire)
                || self.fail_writes_to.lock().unwrap().as_deref() == Some(key.as_str())
            {
                return Err(KeepMobileError::StorageError {
                    msg: "write failed".into(),
                });
            }
            let unkept = match self.fails_until_restart.lock().unwrap().as_mut() {
                Some((failing, left)) if *failing == key && *left > 0 => {
                    if *left != usize::MAX {
                        *left -= 1;
                    }
                    true
                }
                _ => false,
            };
            if unkept {
                let mut kept = self.data.lock().unwrap();
                let held = kept.get(&key).cloned();
                self.durable
                    .lock()
                    .unwrap()
                    .entry(key.clone())
                    .or_insert(held);
                kept.insert(key, data);
                return Err(KeepMobileError::StorageError {
                    msg: "write not committed".into(),
                });
            }
            self.durable.lock().unwrap().remove(&key);
            let lands_failing = match self.lands_then_fails.lock().unwrap().as_mut() {
                Some((landing, left)) if *landing == key && *left > 0 => {
                    *left -= 1;
                    *left == 0
                }
                _ => false,
            };
            self.data.lock().unwrap().insert(key, data);
            if lands_failing {
                return Err(KeepMobileError::StorageError {
                    msg: "write reported failed after it landed".into(),
                });
            }
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            run_hook(&self.on_load, &key);
            if self.unreadable.lock().unwrap().as_deref() == Some(key.as_str()) {
                return Err(KeepMobileError::StorageError {
                    msg: "the record will not decrypt".into(),
                });
            }
            self.data
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            self.held()
                .into_iter()
                .map(|group| ShareMetadataInfo {
                    name: "share".into(),
                    identifier: 1,
                    threshold: 1,
                    total_shares: 1,
                    group_pubkey: hex::decode(group).unwrap(),
                    did_backup: false,
                })
                .collect()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            if self
                .registry_reads_before_fault
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_err()
                && self
                    .registry_faults
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
            {
                return crate::storage::ShareRegistryRead::Unavailable;
            }
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            run_hook(&self.before_delete, &key);
            if self.fail_deletes_before.lock().unwrap().as_deref() == Some(key.as_str()) {
                return Err(KeepMobileError::StorageError {
                    msg: "delete failed".into(),
                });
            }
            self.data.lock().unwrap().remove(&key);
            // A record that would not load is gone once deleted.
            let mut unreadable = self.unreadable.lock().unwrap();
            if unreadable.as_deref() == Some(key.as_str()) {
                *unreadable = None;
            }
            drop(unreadable);
            self.quarantined.lock().unwrap().retain(|g| *g != key);
            let mut held = self.held();
            held.retain(|g| *g != key);
            *self.held.lock().unwrap() = Some(held);
            run_hook(&self.on_delete, &key);
            if self.fail_deletes_to.lock().unwrap().as_deref() == Some(key.as_str()) {
                return Err(KeepMobileError::StorageError {
                    msg: "delete failed after the record went".into(),
                });
            }
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            if self.pointer_unreadable.load(Ordering::Acquire)
                || self.get_none.load(Ordering::Acquire)
            {
                return None;
            }
            let pointer = self.pointer();
            if !self.infer_single.load(Ordering::Acquire) {
                return pointer;
            }
            let held = self.held();
            pointer
                .filter(|p| held.contains(p))
                .or_else(|| (held.len() == 1).then(|| held[0].clone()))
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            if self.pointer_unreadable.load(Ordering::Acquire) {
                return crate::signing_policy::StorageRead::Unavailable;
            }
            match self.pointer() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, key: Option<String>) -> Result<(), KeepMobileError> {
            if self.fail_pointer_writes.load(Ordering::Acquire) {
                return Err(KeepMobileError::StorageError {
                    msg: "Failed to save active share key".into(),
                });
            }
            *self.active.lock().unwrap() = Some(key);
            Ok(())
        }
    }

    // (a) Configs serialized before the transport_secret/connect_secret fields
    // existed must still deserialize, leaving the new fields as None.
    #[test]
    fn old_bunker_config_deserializes() {
        let legacy = br#"{"enabled":true,"authorized_clients":["abc"]}"#;
        let config: StoredBunkerConfig = serde_json::from_slice(legacy).unwrap();
        assert!(config.enabled);
        assert_eq!(config.authorized_clients, vec!["abc".to_string()]);
        assert!(config.transport_secret.is_none());
        assert!(config.connect_secret.is_none());
        assert!(config.pending_revokes.is_empty());
        assert!(!config.pending_revoke_all);
        assert!(config.unsettled_nostrconnect.is_empty());
    }

    // (c) A fresh storage generates and persists new transport key + secret.
    #[test]
    fn fresh_storage_generates_and_persists() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());

        assert!(load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .is_none());

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert!(!secret.is_empty());

        let stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .expect("config persisted on first start");
        assert_eq!(
            stored
                .transport_secret
                .as_deref()
                .and_then(decode_transport_secret)
                .map(|t| *t),
            Some(*transport)
        );
        assert_eq!(stored.connect_secret.as_deref(), Some(secret.as_str()));
    }

    // (b) Starting the bunker twice against the same storage reuses the same
    // transport key + connect secret, so the derived bunker:// URI is stable.
    #[test]
    fn restart_reuses_persisted_keys() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (transport1, secret1) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let (transport2, secret2) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        assert_eq!(*transport1, *transport2);
        assert_eq!(*secret1, *secret2);
    }

    // Corrupt (invalid-hex transport) or empty (blank connect secret) persisted
    // values must be treated as absent: regenerated to valid material, persisted,
    // and stable across the next load — the junk is never propagated.
    #[test]
    fn corrupt_or_empty_keys_regenerate_and_persist() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());

        let stored = StoredBunkerConfig {
            transport_secret: Some("zzz".into()),
            connect_secret: Some(String::new()),
            ..StoredBunkerConfig::default()
        };
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert!(!secret.is_empty());
        assert_ne!(secret.as_str(), "");
        assert_eq!(transport.len(), 32);

        let reloaded = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .expect("regenerated config persisted");
        assert_eq!(
            reloaded
                .transport_secret
                .as_deref()
                .and_then(decode_transport_secret)
                .map(|t| *t),
            Some(*transport)
        );
        assert_eq!(reloaded.connect_secret.as_deref(), Some(secret.as_str()));

        let (transport2, secret2) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*transport, *transport2);
        assert_eq!(*secret, *secret2);
    }

    /// A prompt that is never answered is a denial, not a wait without end.
    ///
    /// The implementation is required to bound its own wait and keep-android
    /// does, so this is the backstop for one that does not. Before it, the
    /// handler read the foreign answer straight through and a callback that
    /// never returned stopped every later request from every client.
    #[test]
    fn an_unanswered_prompt_is_denied_rather_than_waited_on() {
        struct NeverAnswers(Mutex<std::sync::mpsc::Receiver<()>>, Arc<AtomicBool>);
        impl BunkerCallbacks for NeverAnswers {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                self.1.store(true, Ordering::Release);
                // Parked until the test ends, which is what an implementation
                // with no timeout of its own does.
                let _ = self.0.lock().unwrap().recv();
                BunkerApprovalResult {
                    approved: true,
                    remember: BunkerRememberDuration::Forever,
                }
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        // Held so the sender outlives the call and the callback stays parked
        // rather than waking on a disconnect.
        let (_hold, rx) = std::sync::mpsc::channel();
        let asked = Arc::new(AtomicBool::new(false));
        // `mobile` stays owned here: it holds a runtime of its own, and
        // letting the bridge carry the last reference into the async block
        // below drops that runtime from inside an async context, which panics.
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(NeverAnswers(Mutex::new(rx), Arc::clone(&asked))),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_millis(200),
            generation: 0,
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);

        let started = std::time::Instant::now();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let result =
            rt.block_on(async { ServerCallbacks::request_approval(&bridge, an_approval()) });

        assert!(
            !result.approved,
            "an unanswered prompt must not be approved"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the wait must be bounded by the timeout, not by the callback"
        );
        assert!(asked.load(Ordering::Acquire), "the platform was asked");
    }

    /// Prompts that never came back do not accumulate without limit. Past the
    /// ceiling the answer is a refusal without asking, so a platform that
    /// never returns costs a bounded number of parked threads rather than
    /// steady memory and thread pressure on the whole app.
    #[test]
    fn prompts_that_never_return_stop_being_asked() {
        struct NeverAnswers(Mutex<std::sync::mpsc::Receiver<()>>);
        impl BunkerCallbacks for NeverAnswers {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                let _ = self.0.lock().unwrap().recv();
                BunkerApprovalResult {
                    approved: true,
                    remember: BunkerRememberDuration::Forever,
                }
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (_hold, rx) = std::sync::mpsc::channel();
        let outstanding = Arc::new(AtomicUsize::new(0));
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(NeverAnswers(Mutex::new(rx))),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_millis(50),
            generation: 0,
            outstanding: Arc::clone(&outstanding),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for _ in 0..MAX_OUTSTANDING_APPROVALS + 3 {
                assert!(!ServerCallbacks::request_approval(&bridge, an_approval()).approved);
            }
        });

        // Every slot is held by a thread still parked in the platform call, and
        // nothing above the ceiling was handed out.
        assert_eq!(
            outstanding.load(Ordering::Acquire),
            MAX_OUTSTANDING_APPROVALS,
            "outstanding prompts must stop at the ceiling"
        );
    }

    /// A slot is released however the platform call ends, including when it
    /// panics, so a panicking callback does not retire a slot for good.
    #[test]
    fn a_panicking_prompt_releases_its_slot() {
        struct Panics(Arc<AtomicUsize>);
        impl BunkerCallbacks for Panics {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                self.0.fetch_add(1, Ordering::AcqRel);
                panic!("the platform callback failed");
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let outstanding = Arc::new(AtomicUsize::new(0));
        let asked = Arc::new(AtomicUsize::new(0));
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(Panics(Arc::clone(&asked))),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(5),
            generation: 0,
            outstanding: Arc::clone(&outstanding),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for _ in 0..MAX_OUTSTANDING_APPROVALS + 2 {
                assert!(
                    !ServerCallbacks::request_approval(&bridge, an_approval()).approved,
                    "a panicking prompt is a refusal"
                );
            }
        });

        assert_eq!(
            outstanding.load(Ordering::Acquire),
            0,
            "a panicking callback must not retire its slot"
        );
        assert_eq!(
            asked.load(Ordering::Acquire),
            MAX_OUTSTANDING_APPROVALS + 2,
            "every request reached the platform"
        );
    }

    fn an_approval() -> ApprovalRequest {
        ApprovalRequest {
            app_pubkey: PublicKey::from_slice(
                keep_core::keys::NostrKeypair::generate()
                    .unwrap()
                    .public_bytes(),
            )
            .unwrap(),
            app_name: "an app".into(),
            method: "sign_event".into(),
            event_kind: None,
            event_content: None,
            requested_permissions: None,
            http_auth: None,
        }
    }

    // Two properties of the approval bridge, in the two runtime shapes that
    // can reach it.
    //
    // On one worker thread, the foreign callback blocks on a channel that only
    // another spawned task can feed. That task is queued behind the blocking
    // call, so it runs only because `block_in_place` sends the core to another
    // thread: without it the single worker is occupied, the feeder never runs
    // and the callback reports the refusal its timeout produces.
    //
    // On a current-thread runtime the same call must not panic, which is what
    // the flavor gate buys over the bare `Handle::try_current()` the FROST path
    // in `lib.rs` uses. `block_in_place` would abort there.
    #[test]
    fn the_approval_bridge_leaves_the_worker_and_survives_a_current_thread_runtime() {
        struct Waiter(Mutex<Option<std::sync::mpsc::Receiver<()>>>);
        impl BunkerCallbacks for Waiter {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                let rx = self.0.lock().unwrap().take().expect("one call per Waiter");
                BunkerApprovalResult {
                    approved: rx.recv_timeout(Duration::from_secs(5)).is_ok(),
                    remember: BunkerRememberDuration::OneHour,
                }
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let bridge = |rx| CallbackBridge {
            group: group(),
            callbacks: Arc::new(Waiter(Mutex::new(Some(rx)))),
            mobile: Arc::clone(&mobile),
            approval_timeout: APPROVAL_TIMEOUT,
            generation: 0,
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        let ask = |bridge: &CallbackBridge| {
            ServerCallbacks::request_approval(
                bridge,
                ApprovalRequest {
                    app_pubkey: PublicKey::from_slice(
                        keep_core::keys::NostrKeypair::generate()
                            .unwrap()
                            .public_bytes(),
                    )
                    .unwrap(),
                    app_name: "an app".into(),
                    method: "sign_event".into(),
                    event_kind: None,
                    event_content: None,
                    requested_permissions: None,
                    http_auth: None,
                },
            )
        };

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = bridge(rx);
        make_live(&worker);
        let result = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                tokio::spawn(async move {
                    tokio::spawn(async move {
                        let _ = tx.send(());
                    });
                    ask(&worker)
                })
                .await
                .unwrap()
            });
        assert!(
            result.approved,
            "the blocking callback kept the only worker, so the task that answers it never ran"
        );
        assert!(
            matches!(
                result.remember,
                keep_nip46::types::RememberDuration::OneHour
            ),
            "the remember duration must survive the bridge unchanged"
        );

        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(()).unwrap();
        let single = bridge(rx);
        make_live(&single);
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { ask(&single) });
        assert!(result.approved, "the answer must survive the fallback path");
    }

    // Rotating replaces both persisted secrets, so the derived bunker:// URL
    // changes and any previously leaked URL can no longer pair.
    #[test]
    fn rotate_credentials_changes_transport_and_connect_secret() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());

        let (transport1, secret1) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        handler.rotate_bunker_credentials(None).unwrap();

        let (transport2, secret2) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_ne!(*transport1, *transport2, "transport secret must rotate");
        assert_ne!(
            secret1.as_str(),
            secret2.as_str(),
            "connect secret must rotate"
        );
        assert_eq!(transport2.len(), 32);
    }

    const GROUP: [u8; 32] = [7; 32];

    fn remembered(client: &PublicKey) -> keep_core::relay::StoredBunkerPermission {
        keep_core::relay::StoredBunkerPermission {
            pubkey_hex: client.to_hex(),
            name: "client".into(),
            permissions: keep_nip46::Permission::SIGN_EVENT.bits(),
            auto_approve_kinds: vec![1],
            duration: keep_core::relay::StoredPermissionDuration::Forever,
            connected_at: 0,
            timed_kind_grants: Vec::new(),
            explicitly_remembered: Some(true),
            kinds_vetted: true,
            paired: false,
        }
    }

    fn restored_clients(mobile: &KeepMobile) -> Vec<String> {
        let (transport, _) = load_or_create_bunker_keys(mobile, &group()).unwrap();
        mobile
            .load_bunker_permissions(&group(), &grant_scope(&transport, &GROUP).unwrap())
            .into_iter()
            .map(|grant| grant.pubkey_hex)
            .collect()
    }

    /// Remembers grants for `clients` and lists them, as the platform lists
    /// every client that holds a grant.
    fn persist_remembered(mobile: &KeepMobile, clients: &[PublicKey]) {
        set_listed(mobile, clients.iter().map(PublicKey::to_hex).collect());
        persist_grants(mobile, clients);
    }

    fn persist_grants(mobile: &KeepMobile, clients: &[PublicKey]) {
        let (transport, _) = load_or_create_bunker_keys(mobile, &group()).unwrap();
        mobile
            .persist_bunker_permissions(
                &group(),
                clients.iter().map(remembered).collect(),
                &grant_scope(&transport, &GROUP).unwrap(),
                || true,
            )
            .unwrap();
    }

    fn set_listed(mobile: &KeepMobile, clients: Vec<String>) {
        with_bunker_config(mobile, &group(), |stored| {
            stored.authorized_clients = clients;
            crate::persistence::persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();
    }

    // A client the platform dropped from its list without a revoke keeps no
    // grant: a start neither serves nor keeps it, so listing that client
    // again later does not bring it back.
    #[test]
    fn a_start_drops_the_grants_of_unlisted_clients() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (listed, mixed_case, unlisted) = (
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        );
        persist_grants(&mobile, &[listed, mixed_case, unlisted]);
        set_listed(
            &mobile,
            vec![
                listed.to_hex(),
                mixed_case.to_hex().to_uppercase(),
                "not a key".into(),
            ],
        );
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        let mut served = served_clients(&handler);
        served.sort();
        let mut expected = vec![listed.to_hex(), mixed_case.to_hex()];
        expected.sort();
        assert_eq!(served, expected);
        let mut stored = restored_clients(&mobile);
        stored.sort();
        assert_eq!(stored, expected, "the unlisted client's grant is gone");

        set_listed(
            &mobile,
            vec![listed.to_hex(), mixed_case.to_hex(), unlisted.to_hex()],
        );
        assert!(!served_clients(&handler).contains(&unlisted.to_hex()));
    }

    #[test]
    fn a_start_with_no_listed_clients_restores_none() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        persist_remembered(&mobile, &[nostr_sdk::Keys::generate().public_key()]);
        set_listed(&mobile, Vec::new());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(served_clients(&handler).is_empty());
        assert!(restored_clients(&mobile).is_empty());
    }

    #[test]
    fn the_engine_reads_the_authorized_client_list_on_each_connect() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let client = nostr_sdk::Keys::generate().public_key();
        set_listed(
            &mobile,
            vec![client.to_hex().to_uppercase(), "not a key".into()],
        );
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(NoCallbacks),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        assert_eq!(
            ServerCallbacks::client_listing(&bridge),
            ClientListing::Listed(HashSet::from([client]))
        );

        mem.data
            .lock()
            .unwrap()
            .insert(bunker_key(), b"not json".to_vec());
        assert_eq!(
            ServerCallbacks::client_listing(&bridge),
            ClientListing::Unavailable
        );
    }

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

    // With no bunker running there is no engine to persist a revoke, so the
    // revoke has to reach the persisted grants itself, or the next start
    // restores the client it revoked.
    #[test]
    fn a_revoke_while_stopped_removes_the_persisted_grants() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (a, b) = (
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        );
        persist_remembered(&mobile, &[a, b]);
        assert_eq!(restored_clients(&mobile).len(), 2);

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        handler.revoke_client(a.to_hex(), None).unwrap();
        assert_eq!(restored_clients(&mobile), vec![b.to_hex()]);
        handler.revoke_all_clients(None).unwrap();
        assert!(restored_clients(&mobile).is_empty());
    }

    // A client remembered before a rotation would otherwise sign its
    // remembered kinds under the new bunker key without pairing again, since
    // that key is public as the author of every response.
    #[test]
    fn grants_from_before_a_rotation_are_not_restored() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        persist_remembered(&mobile, &[nostr_sdk::Keys::generate().public_key()]);
        assert_eq!(restored_clients(&mobile).len(), 1);

        BunkerHandler::new(Arc::clone(&mobile))
            .rotate_bunker_credentials(None)
            .unwrap();
        assert!(restored_clients(&mobile).is_empty());
    }

    // A grant was approved for the identity the bunker signed as, so one made
    // while another share was active is not restored.
    #[test]
    fn grants_for_another_share_are_not_restored() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        persist_remembered(&mobile, &[nostr_sdk::Keys::generate().public_key()]);
        let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert!(mobile
            .load_bunker_permissions(&group(), &grant_scope(&transport, &[8; 32]).unwrap())
            .is_empty());
        assert_eq!(restored_clients(&mobile).len(), 1);
    }

    // Grants saved before they were tagged with a bunker key cannot be told
    // apart from grants made before a rotation.
    #[test]
    fn untagged_grants_are_not_restored() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let key = crate::relay_config_key(Some(&group()));
        let stored = crate::persistence::StoredRelayConfig {
            bunker_permissions: vec![remembered(&nostr_sdk::Keys::generate().public_key())],
            ..Default::default()
        };
        crate::persistence::persist_relay_config(&mobile.storage, &key, &stored).unwrap();
        assert!(restored_clients(&mobile).is_empty());
    }

    fn engine_knowing(
        client: &PublicKey,
    ) -> (
        Arc<SignerHandler>,
        Arc<tokio::sync::Mutex<keep_nip46::PermissionManager>>,
    ) {
        let mut pm = keep_nip46::PermissionManager::new();
        assert!(pm.connect(*client, "client".into()));
        let permissions = Arc::new(tokio::sync::Mutex::new(pm));
        let handler = Arc::new(SignerHandler::new(
            Arc::new(tokio::sync::Mutex::new(keep_core::keyring::Keyring::new())),
            Arc::clone(&permissions),
            Arc::new(tokio::sync::Mutex::new(keep_nip46::AuditLog::new(10))),
            None,
        ));
        (handler, permissions)
    }

    // The app makes a new handler for every start, so a revoke can arrive
    // through one that did not start the running bunker, and must still reach
    // its engine.
    #[test]
    fn a_revoke_reaches_a_bunker_started_through_another_handler() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, permissions) = engine_knowing(&client);
        assert!(BunkerHandler::new(Arc::clone(&mobile))
            .publish_server(
                String::new(),
                &engine,
                Arc::new(AtomicBool::new(true)),
                *mobile.live_generation.borrow(),
                &group(),
                tokio::sync::oneshot::channel().0,
                None,
                ""
            )
            .is_ok());

        BunkerHandler::new(Arc::clone(&mobile))
            .revoke_client(client.to_hex(), None)
            .unwrap();
        assert!(mobile
            .runtime
            .block_on(permissions.lock())
            .get_app(&client)
            .is_none());
    }

    // `stop_bunker` must reach the flag of the server it stops, or that server
    // keeps persisting while it winds down.
    #[test]
    fn stopping_a_bunker_clears_its_serving_flag() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (engine, _) = engine_knowing(&nostr_sdk::Keys::generate().public_key());
        let serving = Arc::new(AtomicBool::new(true));
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        assert!(handler
            .publish_server(
                String::new(),
                &engine,
                Arc::clone(&serving),
                *mobile.live_generation.borrow(),
                &group(),
                tx,
                None,
                ""
            )
            .is_ok());
        handler.stop_bunker();
        assert!(!serving.load(Ordering::Acquire));
        assert!(rx.try_recv().is_ok(), "the server is signalled to stop");
    }

    // A stop while a start is still connecting finds no server to signal. The
    // start must see it and not publish, or it leaves a server running that
    // nothing can stop or revoke.
    #[test]
    fn a_stop_during_a_start_stops_that_start() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (engine, _) = engine_knowing(&nostr_sdk::Keys::generate().public_key());
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        handler.lifecycle().starting = true;
        handler.stop_bunker();
        let published = handler.publish_server(
            "bunker://".into(),
            &engine,
            Arc::new(AtomicBool::new(true)),
            *mobile.live_generation.borrow(),
            &group(),
            tokio::sync::oneshot::channel().0,
            None,
            "",
        );
        assert!(
            matches!(published, Err(KeepMobileError::BunkerStoppedWhileStarting)),
            "{published:?}"
        );
        assert!(handler.live_handler(&group()).is_none());
        assert!(handler.get_bunker_url().is_none());

        assert!(
            handler
                .publish_server(
                    "bunker://".into(),
                    &engine,
                    Arc::new(AtomicBool::new(true)),
                    *mobile.live_generation.borrow(),
                    &group(),
                    tokio::sync::oneshot::channel().0,
                    None,
                    ""
                )
                .is_ok(),
            "the request stops one start, not the next"
        );

        // A server that stopped by itself leaves its sender behind, and a stop
        // that finds it must still reach the start in flight.
        let restarted = BunkerHandler::new(Arc::clone(&mobile));
        let (dead, _) = tokio::sync::oneshot::channel();
        restarted.lifecycle().shutdown_tx = Some(dead);
        restarted.lifecycle().starting = true;
        restarted.stop_bunker();
        assert!(restarted
            .publish_server(
                "bunker://".into(),
                &engine,
                Arc::new(AtomicBool::new(true)),
                *mobile.live_generation.borrow(),
                &group(),
                tokio::sync::oneshot::channel().0,
                None,
                ""
            )
            .is_err_and(|e| matches!(e, KeepMobileError::BunkerStoppedWhileStarting)));

        let idle = BunkerHandler::new(Arc::clone(&mobile));
        idle.stop_bunker();
        assert!(
            idle.publish_server(
                "bunker://".into(),
                &engine,
                Arc::new(AtomicBool::new(true)),
                *mobile.live_generation.borrow(),
                &group(),
                tokio::sync::oneshot::channel().0,
                None,
                ""
            )
            .is_ok(),
            "a stop with nothing starting leaves no request behind"
        );
    }

    // A rotation stops a bunker started through any handler, so the old keys
    // stop serving and its approvals and persists are refused.
    #[test]
    fn a_rotation_moves_the_live_generation() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let before = *mobile.live_generation.borrow();
        BunkerHandler::new(Arc::clone(&mobile))
            .rotate_bunker_credentials(None)
            .unwrap();
        assert_ne!(*mobile.live_generation.borrow(), before);
    }

    // A server still winding down after a stop must not write back grants a
    // revoke cleared in the meantime.
    #[test]
    fn a_stopped_server_persists_nothing() {
        struct Silent;
        impl BunkerCallbacks for Silent {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                BunkerApprovalResult {
                    approved: false,
                    remember: BunkerRememberDuration::JustThisTime,
                }
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(Silent),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(1),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: grant_scope(&transport, &GROUP).unwrap(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);
        let client = nostr_sdk::Keys::generate().public_key();
        bridge.serving.store(false, Ordering::Release);
        bridge.persist_permissions(vec![remembered(&client)]);
        assert!(restored_clients(&mobile).is_empty());
        bridge.serving.store(true, Ordering::Release);
        mobile
            .live_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
        bridge.persist_permissions(vec![remembered(&client)]);
        assert!(
            restored_clients(&mobile).is_empty(),
            "a server from before a teardown persists nothing either"
        );
        let bridge = CallbackBridge {
            group: group(),
            generation: *mobile.live_generation.borrow(),
            ..bridge
        };
        bridge.persist_permissions(vec![remembered(&client)]);
        assert_eq!(restored_clients(&mobile), vec![client.to_hex()]);
    }

    struct RefusesAndCounts(Arc<AtomicUsize>);
    impl BunkerCallbacks for RefusesAndCounts {
        fn on_log(&self, _event: BunkerLogEvent) {}
        fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
            self.0.fetch_add(1, Ordering::AcqRel);
            BunkerApprovalResult {
                approved: false,
                remember: BunkerRememberDuration::JustThisTime,
            }
        }
        fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
    }

    /// Sends `method` with `params` from `client` to the bunker at `bunker`
    /// and returns its answer, or `None` when none comes within five seconds.
    async fn ask_over_relay(
        client: &nostr_sdk::Client,
        keys: &nostr_sdk::Keys,
        bunker: PublicKey,
        id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Option<serde_json::Value> {
        use nostr_sdk::nips::nip44;
        let mut notifications = client.notifications();
        let request = serde_json::json!({ "id": id, "method": method, "params": params });
        let content = nip44::encrypt(
            keys.secret_key(),
            &bunker,
            serde_json::to_string(&request).unwrap(),
            nip44::Version::V2,
        )
        .unwrap();
        let event = nostr_sdk::EventBuilder::new(Kind::NostrConnect, content)
            .tag(nostr_sdk::Tag::public_key(bunker))
            .sign_with_keys(keys)
            .unwrap();
        client.send_event(&event).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let Ok(nostr_sdk::RelayPoolNotification::Event { event, .. }) =
                    notifications.recv().await
                else {
                    continue;
                };
                if event.kind != Kind::NostrConnect || event.pubkey != bunker {
                    continue;
                }
                let Ok(plain) = nip44::decrypt(keys.secret_key(), &bunker, event.content.as_str())
                else {
                    continue;
                };
                let response: serde_json::Value = serde_json::from_str(&plain).unwrap();
                if response.get("id").and_then(|v| v.as_str()) == Some(id) {
                    return response;
                }
            }
        })
        .await
        .ok()
    }

    /// A kind 1 `sign_event` over the relay: the signed event, or `None` when
    /// the bunker refused or did not answer.
    async fn sign_over_relay(
        client: &nostr_sdk::Client,
        keys: &nostr_sdk::Keys,
        bunker: PublicKey,
        id: &str,
    ) -> Option<nostr_sdk::Event> {
        let unsigned = serde_json::json!({
            "kind": 1,
            "content": id,
            "tags": [],
            "created_at": nostr_sdk::Timestamp::now().as_secs(),
        });
        let params = serde_json::json!([serde_json::to_string(&unsigned).unwrap()]);
        ask_over_relay(client, keys, bunker, id, "sign_event", params)
            .await?
            .get("result")
            .and_then(|v| v.as_str())
            .filter(|r| !r.is_empty())
            .map(|r| <nostr_sdk::Event as nostr_sdk::JsonUtil>::from_json(r).unwrap())
    }

    /// A bunker on `url` serving the grants stored under `scope`, with the
    /// stored connect secret, its engine published through `starter`, and the
    /// task running it.
    fn serve_stored(
        mobile: &Arc<KeepMobile>,
        starter: &BunkerHandler,
        url: &str,
        keyring: Arc<tokio::sync::Mutex<keep_core::keyring::Keyring>>,
        scope: &str,
        prompts: &Arc<AtomicUsize>,
    ) -> (PublicKey, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let (_, secret) = load_or_create_bunker_keys(mobile, &group()).unwrap();
        let pre_grants: Vec<PreGrantedApp> = mobile
            .load_bunker_permissions(&group(), scope)
            .iter()
            .filter_map(PreGrantedApp::from_stored)
            .collect();
        let serving = Arc::new(AtomicBool::new(true));
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(RefusesAndCounts(Arc::clone(prompts))),
            mobile: Arc::clone(mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: scope.to_owned(),
            serving: Arc::clone(&serving),
        };
        let invalidated = mobile.live_generation.subscribe();
        let server = mobile.runtime.block_on(async {
            Server::new_with_config(
                keyring,
                None,
                None,
                &[url.to_owned()],
                Some(Arc::new(bridge) as Arc<dyn ServerCallbacks>),
                ServerConfig {
                    pre_grants,
                    expected_secret: Some(secret.as_str().to_owned()),
                    ..ServerConfig::default()
                },
            )
            .await
            .unwrap()
        });
        let bunker = server.pubkey();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let generation = *mobile.live_generation.borrow();
        assert!(starter
            .publish_server(
                String::new(),
                &server.handler(),
                Arc::clone(&serving),
                generation,
                &group(),
                tx,
                None,
                ""
            )
            .is_ok());
        let running = starter.serve(server, rx, invalidated, Arc::clone(&serving));
        std::thread::sleep(Duration::from_millis(500));
        (bunker, serving, running)
    }

    // A start reads RUNNING as soon as it returns, not once its task is
    // scheduled, and a stop after that still ends at STOPPED.
    #[test]
    fn a_served_bunker_reads_running_before_its_task_runs() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(storage).unwrap());
        let relay = mobile
            .runtime
            .block_on(nostr_relay_builder::MockRelay::run())
            .unwrap();
        let url = mobile.runtime.block_on(relay.url()).to_string();
        let mut keyring = keep_core::keyring::Keyring::new();
        let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
        keyring
            .load_key(
                *keypair.public_bytes(),
                *keypair.secret_bytes(),
                keep_core::keys::KeyType::Nostr,
                "test".into(),
            )
            .unwrap();
        let server = mobile
            .runtime
            .block_on(Server::new_with_config(
                Arc::new(tokio::sync::Mutex::new(keyring)),
                None,
                None,
                &[url],
                None,
                ServerConfig::default(),
            ))
            .unwrap();

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        handler.set_status(STATUS_STARTING);
        let serving = Arc::new(AtomicBool::new(true));
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(handler
            .publish_server(
                String::new(),
                &server.handler(),
                Arc::clone(&serving),
                *mobile.live_generation.borrow(),
                &group(),
                tx,
                None,
                ""
            )
            .is_ok());
        let running = handler.serve(server, rx, mobile.live_generation.subscribe(), serving);
        assert_eq!(handler.load_status(), STATUS_RUNNING);

        handler.stop_bunker();
        mobile.runtime.block_on(running).unwrap();
        assert_eq!(handler.load_status(), STATUS_STOPPED);
    }

    // A revoke takes the client out of the app's list however it was written
    // there, leaves the others, and replaces only the connect secret; revoking
    // every client clears the list.
    #[test]
    fn a_revoke_rotates_only_the_connect_secret_and_drops_the_client() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (a, b) = (
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        );
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let mut stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        stored.authorized_clients = vec![
            a.to_hex(),
            nostr_sdk::ToBech32::to_bech32(&a).unwrap(),
            b.to_hex(),
        ];
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();
        let before = *mobile.live_generation.borrow();

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        handler.revoke_client(a.to_hex(), None).unwrap();
        let stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        assert_eq!(stored.authorized_clients, vec![b.to_hex()]);
        let (kept, rotated) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*kept, *transport);
        assert_ne!(rotated.as_str(), secret.as_str());
        assert_ne!(
            *mobile.live_generation.borrow(),
            before,
            "a running bunker stops"
        );

        handler.revoke_all_clients(None).unwrap();
        let stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        assert!(stored.authorized_clients.is_empty());
        let (kept, again) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*kept, *transport);
        assert_ne!(again.as_str(), rotated.as_str());
    }

    /// A client on `url` listening for the bunker at `bunker`'s answers.
    fn listening(
        mobile: &KeepMobile,
        url: &str,
        keys: &nostr_sdk::Keys,
        bunker: PublicKey,
    ) -> nostr_sdk::Client {
        mobile.runtime.block_on(async {
            let client = nostr_sdk::Client::new(keys.clone());
            client.add_relay(url).await.unwrap();
            client.connect().await;
            client
                .subscribe(
                    nostr_sdk::Filter::new()
                        .kind(Kind::NostrConnect)
                        .author(bunker)
                        .pubkey(keys.public_key()),
                    None,
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            client
        })
    }

    fn error_of(answer: Option<serde_json::Value>) -> Option<String> {
        answer
            .expect("the bunker answers")
            .get("error")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    }

    // End to end over a relay under the production bunker config, signing
    // locally as a 1-of-1 bunker does. The kill switch thrown while the bunker
    // runs refuses a kind it signs without a prompt, and released lets it sign
    // again. Nothing asks the user either way.
    #[test]
    fn the_kill_switch_stops_a_running_bunker_end_to_end() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let scope = grant_scope(&transport, &GROUP).unwrap();
        let prompts = Arc::new(AtomicUsize::new(0));
        let relay = mobile
            .runtime
            .block_on(nostr_relay_builder::MockRelay::run())
            .unwrap();
        let url = mobile.runtime.block_on(relay.url()).to_string();
        let keyring = {
            let mut keyring = keep_core::keyring::Keyring::new();
            let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
            keyring
                .load_key(
                    *keypair.public_bytes(),
                    *keypair.secret_bytes(),
                    keep_core::keys::KeyType::Nostr,
                    "test".into(),
                )
                .unwrap();
            Arc::new(tokio::sync::Mutex::new(keyring))
        };
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(RefusesAndCounts(Arc::clone(&prompts))),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: scope,
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);
        let config = bunker_server_config(&mobile, secret.as_str(), Vec::new()).unwrap();
        let mut server = mobile
            .runtime
            .block_on(Server::new_with_config(
                keyring,
                None,
                None,
                std::slice::from_ref(&url),
                Some(Arc::new(bridge) as Arc<dyn ServerCallbacks>),
                config,
            ))
            .unwrap();
        let bunker = server.pubkey();
        let running = mobile.runtime.spawn(async move {
            let _ = server.run().await;
        });
        std::thread::sleep(Duration::from_millis(500));

        let app = nostr_sdk::Keys::generate();
        let client = listening(&mobile, &url, &app, bunker);
        let ask = |id: &str, method: &str, params: serde_json::Value| {
            mobile
                .runtime
                .block_on(ask_over_relay(&client, &app, bunker, id, method, params))
        };
        let connect = serde_json::json!([bunker.to_hex(), secret.as_str()]);
        assert_eq!(error_of(ask("connect", "connect", connect)), None);
        let reaction = |id: &str| {
            let unsigned = serde_json::json!({
                "kind": 7, "content": "+", "tags": [],
                "created_at": nostr_sdk::Timestamp::now().as_secs(),
            });
            ask(id, "sign_event", serde_json::json!([unsigned.to_string()]))
        };
        assert_eq!(
            error_of(reaction("before")),
            None,
            "kind 7 signs unprompted"
        );

        mobile.set_kill_switch(true).unwrap();
        assert_eq!(
            error_of(reaction("engaged")).as_deref(),
            Some("Permission denied"),
            "the engaged switch refuses it"
        );

        mobile.set_kill_switch(false).unwrap();
        assert_eq!(
            error_of(reaction("released")),
            None,
            "released, it signs again"
        );
        assert_eq!(prompts.load(Ordering::Acquire), 0, "nothing asked the user");
        running.abort();
        mobile.runtime.block_on(client.disconnect());
    }

    // The bunker's flag starts from the persisted switch, and engaged when
    // the switch cannot be read.
    #[test]
    fn the_bunker_flag_starts_from_the_persisted_switch() {
        let flag = |stored: Option<&[u8]>| {
            let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
            if let Some(bytes) = stored {
                storage
                    .store_share_by_key(
                        crate::KILL_SWITCH_STORAGE_KEY.into(),
                        bytes.to_vec(),
                        crate::persistence::storage_metadata("kill_switch"),
                    )
                    .unwrap();
            }
            KeepMobile::new(storage)
                .unwrap()
                .kill_switch
                .load(Ordering::Acquire)
        };
        assert!(!flag(None), "never set reads as released");
        assert!(!flag(Some(b"false")));
        assert!(flag(Some(b"true")));
        assert!(flag(Some(b"not json")), "unreadable reads as engaged");
    }

    // A write that fails leaves the bunker refusing: engaging takes effect
    // anyway, and releasing does not.
    #[test]
    fn a_failed_switch_write_leaves_the_bunker_flag_engaged() {
        let mem = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(mem.clone() as Arc<dyn SecureStorage>).unwrap();
        let engaged = || mobile.kill_switch.load(Ordering::Acquire);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::KILL_SWITCH_STORAGE_KEY.into());
        assert!(mobile.set_kill_switch(true).is_err());
        assert!(engaged(), "engaging holds without the write");
        *mem.fail_writes_to.lock().unwrap() = None;
        mobile.set_kill_switch(true).unwrap();
        *mem.fail_writes_to.lock().unwrap() = Some(crate::KILL_SWITCH_STORAGE_KEY.into());
        assert!(mobile.set_kill_switch(false).is_err());
        assert!(engaged(), "releasing needs the write");
    }

    // An engagement that failed to save survives the reread at a bunker start,
    // and only a release that saves clears it.
    #[test]
    fn an_unsaved_engagement_survives_a_bunker_start() {
        let mem = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(mem.clone() as Arc<dyn SecureStorage>).unwrap();
        let engaged = || mobile.kill_switch.load(Ordering::Acquire);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::KILL_SWITCH_STORAGE_KEY.into());
        assert!(mobile.set_kill_switch(true).is_err());
        *mem.fail_writes_to.lock().unwrap() = None;
        bunker_server_config(&mobile, "secret", Vec::new()).unwrap();
        assert!(engaged(), "the reread keeps the unsaved engagement");
        mobile.set_kill_switch(false).unwrap();
        bunker_server_config(&mobile, "secret", Vec::new()).unwrap();
        assert!(!engaged(), "a saved release clears it");
    }

    // An engagement that failed to save reads as engaged everywhere, the app's
    // read, a backup, and the co-sign and ECDH hooks, until a release saves.
    #[test]
    fn an_unsaved_engagement_reads_as_engaged_everywhere() {
        use keep_frost_net::SigningHooks;
        let mem = Arc::new(MemStorage::default());
        // Backed up below, and this storage holds no share record.
        mem.hold(&[]);
        let mobile = KeepMobile::new(mem.clone() as Arc<dyn SecureStorage>).unwrap();
        let hooks = mobile.signing_hooks(tokio::sync::mpsc::channel(1).0, 1);
        let message = [5u8; 32];
        let _held = crate::OwnRequestGuard::hold(&mobile.own_requests_in_flight, &message);
        let session = keep_frost_net::SessionInfo {
            session_id: [9u8; 32],
            message: message.to_vec(),
            threshold: 2,
            participants: vec![1, 2],
            requester: 1,
            message_type: keep_frost_net::MSG_TYPE_NOSTR_EVENT.to_string(),
            structured_payload: None,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        };
        let peer = nostr_sdk::Keys::generate().public_key();
        hooks.pre_sign(&session).unwrap();
        hooks.approve_ecdh(&peer).unwrap();

        *mem.fail_writes_to.lock().unwrap() = Some(crate::KILL_SWITCH_STORAGE_KEY.into());
        assert!(mobile.set_kill_switch(true).is_err());
        *mem.fail_writes_to.lock().unwrap() = None;
        assert!(
            mobile.get_kill_switch().unwrap(),
            "the app reads it engaged"
        );
        assert!(hooks.pre_sign(&session).is_err(), "co-signing refuses");
        assert!(hooks.approve_ecdh(&peer).is_err(), "ECDH refuses");
        let pass = "a-sufficiently-long-passphrase";
        let backup = mobile.create_backup(pass.into()).unwrap();
        let decrypted = crate::decrypt_backup_data(&backup, pass).unwrap();
        assert!(decrypted.config.kill_switch, "a backup carries it engaged");
        *mem.fail_writes_to.lock().unwrap() = Some(crate::KILL_SWITCH_STORAGE_KEY.into());
        assert!(mobile.set_kill_switch(false).is_err());
        *mem.fail_writes_to.lock().unwrap() = None;
        assert!(
            mobile.get_kill_switch().unwrap(),
            "a release that fails to save leaves it engaged"
        );
        assert!(hooks.approve_ecdh(&peer).is_err());

        mobile.set_kill_switch(false).unwrap();
        assert!(!mobile.get_kill_switch().unwrap());
        hooks.pre_sign(&session).unwrap();
        hooks.approve_ecdh(&peer).unwrap();
    }

    // The hooks refuse while an engagement is still being written, before
    // storage reads engaged.
    #[test]
    fn the_hooks_refuse_while_an_engagement_is_written() {
        use keep_frost_net::SigningHooks;
        let mem = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(mem.clone() as Arc<dyn SecureStorage>).unwrap();
        let hooks = Arc::new(mobile.signing_hooks(tokio::sync::mpsc::channel(1).0, 1));
        let peer = nostr_sdk::Keys::generate().public_key();
        hooks.approve_ecdh(&peer).unwrap();
        let refused_mid_write = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen, observer) = (Arc::clone(&refused_mid_write), Arc::clone(&hooks));
        *mem.on_write.lock().unwrap() = Some(Box::new(move || {
            seen.store(observer.approve_ecdh(&peer).is_err(), Ordering::Release);
        }));
        mobile.set_kill_switch(true).unwrap();
        assert!(refused_mid_write.load(Ordering::Acquire));
    }

    // A co-sign prompt approved after the switch was engaged is refused.
    #[test]
    fn an_approval_given_after_engaging_is_refused() {
        use keep_frost_net::SigningHooks;
        let mobile = Arc::new(
            KeepMobile::new(Arc::new(MemStorage::default()) as Arc<dyn SecureStorage>).unwrap(),
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let hooks = mobile.signing_hooks(tx, 1);
        let session = keep_frost_net::SessionInfo {
            session_id: [9u8; 32],
            message: vec![5u8; 32],
            threshold: 2,
            participants: vec![1, 2],
            requester: 1,
            message_type: keep_frost_net::MSG_TYPE_NOSTR_EVENT.to_string(),
            structured_payload: None,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        };
        let mut answer = |engage: bool| {
            let mobile = Arc::clone(&mobile);
            let prompt = rx.blocking_recv();
            std::thread::spawn(move || {
                let (_, respond) = prompt.unwrap();
                if engage {
                    mobile.set_kill_switch(true).unwrap();
                }
                respond.blocking_send(true).unwrap();
            })
        };
        let signer = std::thread::scope(|scope| {
            let signed = scope.spawn(|| hooks.pre_sign(&session));
            answer(false).join().unwrap();
            signed.join().unwrap()
        });
        signer.unwrap();
        let refused = std::thread::scope(|scope| {
            let signed = scope.spawn(|| hooks.pre_sign(&session));
            answer(true).join().unwrap();
            signed.join().unwrap()
        });
        let err = refused.expect_err("engaged while the prompt was open");
        assert!(format!("{err}").contains("disabled"), "{err}");
    }

    // A switch that could not be read at startup is read again when the bunker
    // starts, so the flag follows storage once it reads.
    #[test]
    fn a_bunker_start_rereads_the_switch() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let put = |bytes: &[u8]| {
            storage
                .store_share_by_key(
                    crate::KILL_SWITCH_STORAGE_KEY.into(),
                    bytes.to_vec(),
                    crate::persistence::storage_metadata("kill_switch"),
                )
                .unwrap()
        };
        put(b"not json");
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        assert!(mobile.kill_switch.load(Ordering::Acquire));
        put(b"false");
        bunker_server_config(&mobile, "secret", Vec::new()).unwrap();
        assert!(!mobile.kill_switch.load(Ordering::Acquire));
        put(b"not json");
        bunker_server_config(&mobile, "secret", Vec::new()).unwrap();
        assert!(
            mobile.kill_switch.load(Ordering::Acquire),
            "unreadable reads as engaged"
        );
    }

    // End to end over a relay, with the production callback bridge and grants
    // restored from storage. A revoke made through another handler stops the
    // bunker and leaves nothing to restore, and replaces the connect secret but
    // not the transport key. The bunker started again refuses the revoked
    // client its signing request and its old secret, and the old secret to any
    // key; the new secret works, and a client still remembered signs without
    // pairing again.
    #[test]
    fn a_revoked_client_cannot_sign_or_connect_again_end_to_end() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (transport, old_secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let scope = grant_scope(&transport, &GROUP).unwrap();
        let revoked = nostr_sdk::Keys::generate();
        let kept = nostr_sdk::Keys::generate();
        persist_remembered(&mobile, &[revoked.public_key(), kept.public_key()]);
        let prompts = Arc::new(AtomicUsize::new(0));
        let relay = mobile
            .runtime
            .block_on(nostr_relay_builder::MockRelay::run())
            .unwrap();
        let url = mobile.runtime.block_on(relay.url()).to_string();
        let keyring = {
            let mut keyring = keep_core::keyring::Keyring::new();
            let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
            keyring
                .load_key(
                    *keypair.public_bytes(),
                    *keypair.secret_bytes(),
                    keep_core::keys::KeyType::Nostr,
                    "test".into(),
                )
                .unwrap();
            Arc::new(tokio::sync::Mutex::new(keyring))
        };

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, serving, running) = serve_stored(
            &mobile,
            &starter,
            &url,
            Arc::clone(&keyring),
            &scope,
            &prompts,
        );
        let client = listening(&mobile, &url, &revoked, bunker);
        let signed = mobile
            .runtime
            .block_on(sign_over_relay(&client, &revoked, bunker, "remembered"))
            .expect("a remembered kind is signed");
        signed.verify().unwrap();

        BunkerHandler::new(Arc::clone(&mobile))
            .revoke_client(revoked.public_key().to_hex(), None)
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !running.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(running.is_finished(), "the revoke stops the bunker");
        assert!(!serving.load(Ordering::Acquire));
        assert_eq!(restored_clients(&mobile), vec![kept.public_key().to_hex()]);
        let (kept_transport, new_secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*kept_transport, *transport, "the transport key stays");
        assert_ne!(new_secret.as_str(), old_secret.as_str());

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (again, _, _) = serve_stored(&mobile, &restarter, &url, keyring, &scope, &prompts);
        assert_eq!(again, bunker);
        let connect = |secret: &str| serde_json::json!([bunker.to_hex(), secret]);
        let ask = |client: &nostr_sdk::Client, keys, id, method, params| {
            mobile
                .runtime
                .block_on(ask_over_relay(client, keys, bunker, id, method, params))
        };

        let unsigned = serde_json::json!({
            "kind": 1, "content": "x", "tags": [],
            "created_at": nostr_sdk::Timestamp::now().as_secs(),
        });
        let sign = serde_json::json!([unsigned.to_string()]);
        assert_eq!(
            error_of(ask(&client, &revoked, "revoked-sign", "sign_event", sign)).as_deref(),
            Some("Permission denied"),
            "the revoked client cannot sign"
        );
        assert_eq!(
            error_of(ask(
                &client,
                &revoked,
                "revoked-connect",
                "connect",
                connect(old_secret.as_str())
            ))
            .as_deref(),
            Some("Permission denied"),
            "nor connect with the old secret"
        );
        let fresh = nostr_sdk::Keys::generate();
        let fresh_client = listening(&mobile, &url, &fresh, bunker);
        assert_eq!(
            error_of(ask(
                &fresh_client,
                &fresh,
                "fresh-old",
                "connect",
                connect(old_secret.as_str())
            ))
            .as_deref(),
            Some("Permission denied"),
            "the old secret is refused to any key"
        );
        assert_eq!(
            error_of(ask(
                &fresh_client,
                &fresh,
                "fresh-new",
                "connect",
                connect(new_secret.as_str())
            )),
            None,
            "the new secret is accepted"
        );
        let kept_client = listening(&mobile, &url, &kept, bunker);
        assert!(
            mobile
                .runtime
                .block_on(sign_over_relay(&kept_client, &kept, bunker, "still-kept"))
                .is_some(),
            "a client still remembered signs without pairing again"
        );
        assert_eq!(prompts.load(Ordering::Acquire), 0, "nothing asked the user");
        restarter.stop_bunker();
        for c in [client, fresh_client, kept_client] {
            mobile.runtime.block_on(c.disconnect());
        }
    }

    // End to end over a relay with the production callback bridge: once the
    // platform lists the most clients it allows, a stranger holding the
    // connect secret is refused and granted nothing, a listed client still
    // connects on it, and a slot the platform frees admits the stranger on
    // the secret that replaced it.
    #[test]
    fn a_connect_past_the_listed_cap_is_refused_end_to_end() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let scope = grant_scope(&transport, &GROUP).unwrap();
        let listed = nostr_sdk::Keys::generate();
        let mut clients: Vec<String> = (1..keep_nip46::PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| nostr_sdk::Keys::generate().public_key().to_hex())
            .collect();
        clients.push(listed.public_key().to_hex());
        set_listed(&mobile, clients.clone());
        let prompts = Arc::new(AtomicUsize::new(0));
        let relay = mobile
            .runtime
            .block_on(nostr_relay_builder::MockRelay::run())
            .unwrap();
        let url = mobile.runtime.block_on(relay.url()).to_string();
        let keyring = {
            let mut keyring = keep_core::keyring::Keyring::new();
            let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
            keyring
                .load_key(
                    *keypair.public_bytes(),
                    *keypair.secret_bytes(),
                    keep_core::keys::KeyType::Nostr,
                    "test".into(),
                )
                .unwrap();
            Arc::new(tokio::sync::Mutex::new(keyring))
        };
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, _, _) = serve_stored(&mobile, &starter, &url, keyring, &scope, &prompts);
        let connect = serde_json::json!([bunker.to_hex(), secret.as_str()]);
        let ask = |client: &nostr_sdk::Client, keys, id, method, params| {
            mobile
                .runtime
                .block_on(ask_over_relay(client, keys, bunker, id, method, params))
        };

        let stranger = nostr_sdk::Keys::generate();
        let stranger_client = listening(&mobile, &url, &stranger, bunker);
        assert_eq!(
            error_of(ask(
                &stranger_client,
                &stranger,
                "full",
                "connect",
                connect.clone()
            ))
            .as_deref(),
            Some("Capacity exceeded"),
        );
        assert_eq!(
            error_of(ask(
                &stranger_client,
                &stranger,
                "full-key",
                "get_public_key",
                serde_json::json!([])
            ))
            .as_deref(),
            Some("Permission denied"),
            "the refused connect granted nothing"
        );

        let listed_client = listening(&mobile, &url, &listed, bunker);
        assert_eq!(
            error_of(ask(
                &listed_client,
                &listed,
                "listed",
                "connect",
                connect.clone()
            )),
            None
        );

        clients.remove(0);
        set_listed(&mobile, clients);
        let renewed = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap()
            .connect_secret
            .unwrap();
        assert_ne!(renewed, *secret, "the listed client used the secret up");
        assert_eq!(
            error_of(ask(
                &stranger_client,
                &stranger,
                "freed",
                "connect",
                serde_json::json!([bunker.to_hex(), renewed])
            )),
            None,
            "a freed slot admits the stranger"
        );
        assert_eq!(prompts.load(Ordering::Acquire), 0, "nothing asked the user");
        starter.stop_bunker();
        for c in [stranger_client, listed_client] {
            mobile.runtime.block_on(c.disconnect());
        }
    }

    // A revoke that cannot complete leaves the bunker stopped, so the old
    // secret does not keep serving, and reports the failure.
    #[test]
    fn a_revoke_that_fails_leaves_the_bunker_stopped() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        *mem.fail_writes_to.lock().unwrap() = Some(bunker_key());
        let before = *mobile.live_generation.borrow();
        assert!(BunkerHandler::new(Arc::clone(&mobile))
            .revoke_client(nostr_sdk::Keys::generate().public_key().to_hex(), None)
            .is_err());
        assert_ne!(*mobile.live_generation.borrow(), before, "stopped");
    }

    /// Rolls back `listing` with no relays to drop and a lock nobody holds.
    fn unauthorize_now(
        handler: &BunkerHandler,
        engine: &Arc<SignerHandler>,
        client: &PublicKey,
        listing: u64,
    ) {
        let by = std::time::Instant::now() + Duration::from_secs(5);
        handler.unauthorize(&group(), engine, client, listing, async {}, by);
    }

    fn stored_config(storage: &Arc<dyn SecureStorage>) -> StoredBunkerConfig {
        load_bunker_config(storage, &bunker_key())
            .unwrap()
            .expect("config persisted")
    }

    fn served_clients(handler: &BunkerHandler) -> Vec<String> {
        let (transport, _) = load_or_create_bunker_keys(&handler.mobile, &group()).unwrap();
        handler
            .grants_to_restore(&group(), &grant_scope(&transport, &GROUP).unwrap())
            .unwrap()
            .into_iter()
            .map(|grant| grant.pubkey.to_hex())
            .collect()
    }

    // The grants live in the relay config, a different record from the
    // secret, so a revoke can land its secret and pending mark and then fail
    // to drop them. A start must not serve them, and finishes the revoke when
    // it can.
    #[test]
    fn a_pending_revokes_grants_are_never_served() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (a, b) = (
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        );
        persist_remembered(&mobile, &[a, b]);
        let (_, old_secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        *mem.fail_writes_to.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        handler
            .revoke_client(a.to_hex(), None)
            .expect("the revoke holds once its secret and mark are written");
        assert_eq!(restored_clients(&mobile).len(), 2, "the grant write failed");
        let stored = stored_config(&storage);
        assert_ne!(stored.connect_secret.as_deref(), Some(old_secret.as_str()));
        assert_eq!(stored.pending_revokes, vec![a.to_hex()]);
        assert_eq!(served_clients(&handler), vec![b.to_hex()]);
        assert_eq!(restored_clients(&mobile).len(), 2, "still stored");

        *mem.fail_writes_to.lock().unwrap() = None;
        assert_eq!(served_clients(&handler), vec![b.to_hex()]);
        assert_eq!(restored_clients(&mobile), vec![b.to_hex()], "finished");
        assert!(stored_config(&storage).pending_revokes.is_empty());

        *mem.fail_writes_to.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        handler.revoke_all_clients(None).unwrap();
        assert!(stored_config(&storage).pending_revoke_all);
        assert!(served_clients(&handler).is_empty());
        assert_eq!(restored_clients(&mobile), vec![b.to_hex()], "still stored");
        *mem.fail_writes_to.lock().unwrap() = None;
        assert!(served_clients(&handler).is_empty());
        assert!(restored_clients(&mobile).is_empty());
        assert!(!stored_config(&storage).pending_revoke_all);
    }

    // A start that could not finish a revoke serves without the revoked
    // client's grants, so its first persist replaces them and the mark goes.
    // Kept, the mark would erase a later approval of that client at the next
    // start. A server that a later revoke stopped clears nothing.
    #[test]
    fn a_serving_bunkers_persist_finishes_pending_revokes() {
        struct Silent;
        impl BunkerCallbacks for Silent {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                BunkerApprovalResult {
                    approved: false,
                    remember: BunkerRememberDuration::JustThisTime,
                }
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (a, b) = (
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        );
        persist_remembered(&mobile, &[a, b]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        *mem.fail_writes_to.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        handler.revoke_client(a.to_hex(), None).unwrap();
        assert_eq!(served_clients(&handler), vec![b.to_hex()]);
        assert_eq!(stored_config(&storage).pending_revokes, vec![a.to_hex()]);

        let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(Silent),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: grant_scope(&transport, &GROUP).unwrap(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);
        *mem.fail_writes_to.lock().unwrap() = None;
        set_listed(&mobile, vec![a.to_hex(), b.to_hex()]);
        ServerCallbacks::persist_permissions(&bridge, vec![remembered(&a), remembered(&b)]);
        assert!(stored_config(&storage).pending_revokes.is_empty());
        assert_eq!(served_clients(&handler).len(), 2, "a was approved again");

        *mem.fail_writes_to.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        handler.revoke_client(b.to_hex(), None).unwrap();
        *mem.fail_writes_to.lock().unwrap() = None;
        ServerCallbacks::persist_permissions(&bridge, vec![remembered(&a), remembered(&b)]);
        assert_eq!(stored_config(&storage).pending_revokes, vec![b.to_hex()]);
        assert_eq!(served_clients(&handler), vec![a.to_hex()]);
    }

    // A relay config that cannot be read keeps the mark set, but must not
    // keep the bunker from starting: it restores nothing either way.
    #[test]
    fn an_unreadable_relay_config_does_not_block_a_start_after_a_revoke() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        storage
            .store_share_by_key(
                crate::relay_config_key(Some(&group())),
                b"not json".to_vec(),
                crate::persistence::storage_metadata("relay_config"),
            )
            .unwrap();
        let a = nostr_sdk::Keys::generate().public_key();
        handler.revoke_client(a.to_hex(), None).unwrap();
        assert_eq!(stored_config(&storage).pending_revokes, vec![a.to_hex()]);
        assert!(served_clients(&handler).is_empty());
    }

    // When the secret itself cannot be written the revoke fails, but the
    // client's grants are still dropped where they can be.
    #[test]
    fn a_revoke_that_cannot_write_the_secret_still_drops_the_grants() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (a, b) = (
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        );
        persist_remembered(&mobile, &[a, b]);
        let (_, old_secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        *mem.fail_writes_to.lock().unwrap() = Some(bunker_key());
        assert!(handler.revoke_client(a.to_hex(), None).is_err());
        assert_eq!(restored_clients(&mobile), vec![b.to_hex()]);
        assert!(handler.revoke_all_clients(None).is_err());
        assert!(restored_clients(&mobile).is_empty());
        *mem.fail_writes_to.lock().unwrap() = None;
        let stored = stored_config(&storage);
        assert_eq!(stored.connect_secret.as_deref(), Some(old_secret.as_str()));
        assert!(stored.pending_revokes.is_empty());
        assert!(!stored.pending_revoke_all);
    }

    // A persisted transport secret that is valid 32-byte hex but not a valid
    // secp256k1 scalar (here all-zero) must be rejected and regenerated, so a
    // corrupt key cannot brick the bunker permanently.
    #[test]
    fn invalid_scalar_transport_secret_regenerates() {
        assert!(decode_transport_secret(&"00".repeat(32)).is_none());

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let stored = StoredBunkerConfig {
            transport_secret: Some("00".repeat(32)),
            connect_secret: Some("preserved-secret".into()),
            ..StoredBunkerConfig::default()
        };
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_ne!(*transport, [0u8; 32]);
        assert!(nostr_sdk::secp256k1::SecretKey::from_slice(&transport[..]).is_ok());
        // Regenerating the corrupt transport key must not rotate the still-valid
        // connect secret, or the bunker URL would change on next restart.
        assert_eq!(*secret, "preserved-secret");
        let reloaded = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .expect("config persisted");
        assert_eq!(reloaded.connect_secret.as_deref(), Some("preserved-secret"));
        let (_, secret2) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*secret2, "preserved-secret");
    }

    // Drive the real `KeepMobile::save_bunker_config`: persisted transport key +
    // connect secret survive an unrelated config save (disable + add a client).
    #[test]
    fn save_bunker_config_preserves_secrets() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        let mut stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        stored.pending_revokes = vec!["p".into()];
        stored.pending_revoke_all = true;
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();

        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: false,
                authorized_clients: vec!["c".into()],
                revision: None,
                account: None,
            })
            .unwrap();

        let reloaded = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .expect("config persisted");
        assert!(!reloaded.enabled);
        assert_eq!(reloaded.authorized_clients, vec!["c".to_string()]);
        assert_eq!(
            reloaded
                .transport_secret
                .as_deref()
                .and_then(decode_transport_secret)
                .map(|t| *t),
            Some(*transport)
        );
        assert_eq!(reloaded.connect_secret.as_deref(), Some(secret.as_str()));
        assert_eq!(reloaded.pending_revokes, vec!["p".to_string()]);
        assert!(reloaded.pending_revoke_all);
    }

    #[test]
    fn save_bunker_config_refuses_more_clients_than_the_engine_holds() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let max = keep_nip46::PermissionManager::MAX_CONNECTED_APPS;
        let save = |n: usize| {
            mobile.save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: (0..n).map(|i| format!("{i:064x}")).collect(),
                revision: None,
                account: None,
            })
        };
        save(max).unwrap();
        assert!(matches!(
            save(max + 1),
            Err(KeepMobileError::TooManyAuthorizedClients { max: m }) if m as usize == max
        ));
        let stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        assert_eq!(stored.authorized_clients.len(), max);
    }

    // Saving unrelated config (e.g. toggling enabled) must not rotate the keys.
    #[test]
    fn rewriting_config_preserves_keys() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (transport1, secret1) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        let mut stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        stored.enabled = false;
        stored.authorized_clients.push("client".into());
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();

        let (transport2, secret2) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*transport1, *transport2);
        assert_eq!(*secret1, *secret2);
    }

    // A running bunker holds its own copy of the share, or a handle to the old
    // node, and the relay pins it started with. Tearing the live node down, as
    // deleting or switching the share or editing the pins does, has to stop it
    // too, or it signs on with a share that is gone.
    #[test]
    fn a_running_bunker_stops_when_the_live_node_is_torn_down() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let invalidated = mobile.live_generation.subscribe();
        let status = Arc::new(AtomicU8::new(STATUS_RUNNING));
        let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

        let (_relay, server, url) = mobile.runtime.block_on(async {
            let relay = nostr_relay_builder::MockRelay::run().await.unwrap();
            let url = relay.url().await.to_string();
            let mut keyring = keep_core::keyring::Keyring::new();
            let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
            keyring
                .load_key(
                    *keypair.public_bytes(),
                    *keypair.secret_bytes(),
                    keep_core::keys::KeyType::Nostr,
                    "test".into(),
                )
                .unwrap();
            let server = Server::new_with_config(
                Arc::new(tokio::sync::Mutex::new(keyring)),
                None,
                None,
                std::slice::from_ref(&url),
                None,
                ServerConfig::default(),
            )
            .await
            .unwrap();
            (relay, server, url)
        });
        let bunker = server.pubkey();
        let handler = Arc::downgrade(&server.handler());
        let persisting = Arc::new(AtomicBool::new(true));
        let serving = mobile.runtime.spawn(run_server(
            server,
            shutdown_rx,
            Arc::new(tokio::sync::Notify::new()),
            invalidated,
            Arc::clone(&status),
            Arc::clone(&persisting),
            LiveRelaysSlot::default(),
        ));
        assert!(
            mobile.runtime.block_on(pings_back(&url, bunker)),
            "the server is serving before the teardown"
        );

        mobile.clear_certificate_pins().unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !serving.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(serving.is_finished(), "the server stopped with the node");
        assert_eq!(status.load(Ordering::Acquire), STATUS_STOPPED);
        assert!(
            !persisting.load(Ordering::Acquire),
            "a stopped server persists nothing"
        );
        assert!(
            handler.upgrade().is_none(),
            "the signer, and the share it holds, went with the server"
        );
    }

    /// Whether the bunker at `bunker` answers a NIP-46 `ping` on `url`.
    async fn pings_back(url: &str, bunker: PublicKey) -> bool {
        use nostr_sdk::nips::nip44;
        let keys = nostr_sdk::Keys::generate();
        let client = nostr_sdk::Client::new(keys.clone());
        client.add_relay(url).await.unwrap();
        client.connect().await;
        client
            .subscribe(
                nostr_sdk::Filter::new()
                    .kind(Kind::NostrConnect)
                    .author(bunker)
                    .pubkey(keys.public_key()),
                None,
            )
            .await
            .unwrap();
        let mut notifications = client.notifications();
        // Sent again each second: a ping that reaches the relay before the
        // server has subscribed is not kept for it, since NIP-46 events are
        // ephemeral.
        let mut answered = false;
        for _ in 0..10 {
            let request = serde_json::json!({ "id": "ping", "method": "ping", "params": [] });
            let content = nip44::encrypt(
                keys.secret_key(),
                &bunker,
                request.to_string(),
                nip44::Version::V2,
            )
            .unwrap();
            let event = nostr_sdk::EventBuilder::new(Kind::NostrConnect, content)
                .tag(nostr_sdk::Tag::public_key(bunker))
                .sign_with_keys(&keys)
                .unwrap();
            client.send_event(&event).await.unwrap();
            answered = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let Ok(nostr_sdk::RelayPoolNotification::Event { event, .. }) =
                        notifications.recv().await
                    else {
                        continue;
                    };
                    if event.pubkey != bunker {
                        continue;
                    }
                    if let Ok(plain) =
                        nip44::decrypt(keys.secret_key(), &bunker, event.content.as_str())
                    {
                        return plain.contains("pong");
                    }
                }
            })
            .await
            .unwrap_or(false);
            if answered {
                break;
            }
        }
        client.disconnect().await;
        answered
    }

    // A prompt blocks the server's own task, so a teardown while it is open
    // cannot stop the server until it returns. An approval that comes back
    // after the share changed must not be signed with the old one.
    #[test]
    fn an_approval_that_returns_after_a_teardown_is_refused() {
        struct ApprovesAfterTeardown(Arc<KeepMobile>);
        impl BunkerCallbacks for ApprovesAfterTeardown {
            fn on_log(&self, _event: BunkerLogEvent) {}
            fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
                self.0.invalidate_live_node();
                BunkerApprovalResult {
                    approved: true,
                    remember: BunkerRememberDuration::Forever,
                }
            }
            fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
        }

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(ApprovesAfterTeardown(Arc::clone(&mobile))),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);
        assert!(bridge.is_live_engine());
        let result = ServerCallbacks::request_approval(&bridge, an_approval());
        assert!(!result.approved, "the share changed while it was asked");
    }

    struct ApprovesAndCounts(Arc<AtomicUsize>);
    impl BunkerCallbacks for ApprovesAndCounts {
        fn on_log(&self, _event: BunkerLogEvent) {}
        fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
            self.0.fetch_add(1, Ordering::AcqRel);
            BunkerApprovalResult {
                approved: true,
                remember: BunkerRememberDuration::JustThisTime,
            }
        }
        fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
    }

    const CLIENT_SECRET: &str = "nostrconnect-client-secret";

    fn nostrconnect_uri(client: &PublicKey, relays: &[&str], perms: &str) -> String {
        let encode =
            |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
        let relays: String = relays
            .iter()
            .map(|r| format!("relay={}&", encode(r)))
            .collect();
        format!(
            "nostrconnect://{}?{relays}secret={CLIENT_SECRET}&name=Scanned+App&perms={}",
            client.to_hex(),
            encode(perms)
        )
    }

    /// A bunker on `url` built as a start builds one: under the production
    /// config, with the stored transport key and connect secret, serving the
    /// grants a start restores. Not yet published or run.
    fn nostrconnect_server(
        mobile: &Arc<KeepMobile>,
        starter: &BunkerHandler,
        url: &str,
        prompts: &Arc<AtomicUsize>,
        serving: &Arc<AtomicBool>,
    ) -> Server {
        let (transport, secret) = load_or_create_bunker_keys(mobile, &group()).unwrap();
        let mut keyring = keep_core::keyring::Keyring::new();
        let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
        keyring
            .load_key(
                *keypair.public_bytes(),
                *keypair.secret_bytes(),
                keep_core::keys::KeyType::Nostr,
                "test".into(),
            )
            .unwrap();
        let scope = grant_scope(&transport, &GROUP).unwrap();
        let bridge = CallbackBridge {
            group: group(),
            callbacks: Arc::new(ApprovesAndCounts(Arc::clone(prompts))),
            mobile: Arc::clone(mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: scope.clone(),
            serving: Arc::clone(serving),
        };
        let pre_grants = starter.grants_to_restore(&group(), &scope).unwrap();
        let config = bunker_server_config(mobile, secret.as_str(), pre_grants).unwrap();
        mobile.runtime.block_on(async {
            Server::new_with_config(
                Arc::new(tokio::sync::Mutex::new(keyring)),
                None,
                Some(*transport),
                &[url.to_owned()],
                Some(Arc::new(bridge) as Arc<dyn ServerCallbacks>),
                config,
            )
            .await
            .unwrap()
        })
    }

    /// A [`nostrconnect_server`] published through `starter` with its relay
    /// pool, as a start publishes one, dialing client relays through `proxy`,
    /// and run, with the relays of the clients it restored joined again as a
    /// start joins them.
    fn serve_for_nostrconnect(
        mobile: &Arc<KeepMobile>,
        starter: &BunkerHandler,
        url: &str,
        proxy: Option<std::net::SocketAddr>,
        prompts: &Arc<AtomicUsize>,
    ) -> (PublicKey, tokio::task::JoinHandle<()>) {
        serve_probing(mobile, starter, url, proxy, prompts, probe_pinned_relay)
    }

    /// [`serve_for_nostrconnect`], with the clients' pinned relays checked
    /// by `probe`.
    fn serve_probing<P, F>(
        mobile: &Arc<KeepMobile>,
        starter: &BunkerHandler,
        url: &str,
        proxy: Option<std::net::SocketAddr>,
        prompts: &Arc<AtomicUsize>,
        probe: P,
    ) -> (PublicKey, tokio::task::JoinHandle<()>)
    where
        P: Fn(String, keep_frost_net::CertificatePinSet, bool, Option<std::net::SocketAddr>) -> F,
        F: std::future::Future<Output = Result<(), keep_frost_net::FrostNetError>>,
    {
        let serving = Arc::new(AtomicBool::new(true));
        let generation = *mobile.live_generation.borrow();
        let invalidated = mobile.live_generation.subscribe();
        let server = nostrconnect_server(mobile, starter, url, prompts, &serving);
        let bunker = server.pubkey();
        starter.set_status(STATUS_STARTING);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let grants = starter
            .publish_server(
                String::new(),
                &server.handler(),
                Arc::clone(&serving),
                generation,
                &group(),
                tx,
                None,
                &test_scope(mobile),
            )
            .unwrap();
        mobile
            .runtime
            .block_on(server.handler().replace_restored_grants(&grants));
        starter.publish_relays(
            &server,
            proxy,
            false,
            generation,
            &serving,
            &test_scope(mobile),
            &group(),
        );
        let running = starter.serve(server, rx, invalidated, serving);
        let plan = {
            let _start_guard = starter.start_guard();
            let _cert_pins = mobile.cert_pin_lock.lock().unwrap();
            let live = starter.published_relays().unwrap();
            mobile.runtime.block_on(starter.plan_rejoin(live))
        };
        if let Some(plan) = plan {
            starter.rejoin_nostrconnect_clients(plan, probe);
        }
        std::thread::sleep(Duration::from_millis(500));
        (bunker, running)
    }

    fn test_scope(mobile: &KeepMobile) -> String {
        let (transport, _) = load_or_create_bunker_keys(mobile, &group()).unwrap();
        grant_scope(&transport, &GROUP).unwrap()
    }

    fn mock_relay(mobile: &KeepMobile) -> (nostr_relay_builder::MockRelay, String) {
        let relay = mobile
            .runtime
            .block_on(nostr_relay_builder::MockRelay::run())
            .unwrap();
        let url = mobile.runtime.block_on(relay.url()).to_string();
        (relay, url)
    }

    fn engine_lists(handler: &BunkerHandler, client: &PublicKey) -> bool {
        handler.live_handler(&group()).is_some_and(|engine| {
            handler
                .mobile
                .runtime
                .block_on(engine.list_clients())
                .iter()
                .any(|app| app.pubkey == *client)
        })
    }

    fn is_listed(storage: &Arc<dyn SecureStorage>, client: &PublicKey) -> bool {
        load_bunker_config(storage, &bunker_key())
            .unwrap()
            .is_some_and(|stored| stored.authorized_clients.contains(&client.to_hex()))
    }

    /// The first response from `bunker` that `notifications` carry within
    /// five seconds, decrypted by `app`.
    fn connect_response(
        mobile: &KeepMobile,
        notifications: &mut tokio::sync::broadcast::Receiver<nostr_sdk::RelayPoolNotification>,
        app: &nostr_sdk::Keys,
        bunker: PublicKey,
    ) -> Option<serde_json::Value> {
        use tokio::sync::broadcast::error::RecvError;
        mobile.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let notification = match notifications.recv().await {
                        Ok(notification) => notification,
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => break None,
                    };
                    let nostr_sdk::RelayPoolNotification::Event { event, .. } = notification else {
                        continue;
                    };
                    if event.kind == Kind::NostrConnect && event.pubkey == bunker {
                        let plain = nostr_sdk::nips::nip44::decrypt(
                            app.secret_key(),
                            &bunker,
                            event.content.as_str(),
                        )
                        .ok()?;
                        break serde_json::from_str::<serde_json::Value>(&plain).ok();
                    }
                }
            })
            .await
            .ok()
            .flatten()
        })
    }

    // End to end over two relays, the bunker on its own and the client on
    // one it picked. The parsed request carries no secret; the accepted
    // client hears its own secret back on its relay, signs what it was
    // approved for there and nothing else, cannot use its secret as the
    // bunker's, and once revoked is refused.
    #[test]
    fn a_nostrconnect_client_signs_with_its_approved_perms_until_revoked() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);

        let app = nostr_sdk::Keys::generate();
        let uri = nostrconnect_uri(
            &app.public_key(),
            &[&client_url],
            "sign_event:1,nip44_encrypt",
        );
        let info = starter.parse_nostrconnect(uri.clone()).unwrap();
        assert_eq!(info.client_pubkey, app.public_key().to_hex());
        assert_eq!(info.name.as_deref(), Some("Scanned App"));
        assert_eq!(info.relays.len(), 1);
        assert_eq!(
            info.requested_permissions.as_deref(),
            Some("sign_event:1,nip44_encrypt")
        );
        assert!(!format!("{info:?}").contains(CLIENT_SECRET));
        assert!(
            !is_listed(&storage, &app.public_key()),
            "parsing registers nothing"
        );

        let client = listening(&mobile, &client_url, &app, bunker);
        let mut notifications = client.notifications();
        starter
            .accept_nostrconnect(uri, Some("sign_event:1".into()), None)
            .unwrap();
        let answer = connect_response(&mobile, &mut notifications, &app, bunker)
            .expect("the connect response reaches the client's relay");
        assert_eq!(
            answer.get("result").and_then(|v| v.as_str()),
            Some(CLIENT_SECRET),
            "the response carries the client's own secret"
        );
        assert!(is_listed(&storage, &app.public_key()));
        assert!(engine_lists(&starter, &app.public_key()));

        let signed = mobile
            .runtime
            .block_on(sign_over_relay(&client, &app, bunker, "approved"))
            .expect("an approved kind is signed on the client's relay");
        signed.verify().unwrap();
        let ask = |client: &nostr_sdk::Client, keys, id, method, params| {
            mobile
                .runtime
                .block_on(ask_over_relay(client, keys, bunker, id, method, params))
        };
        let encrypt = serde_json::json!([nostr_sdk::Keys::generate().public_key().to_hex(), "x"]);
        assert_eq!(
            error_of(ask(
                &client,
                &app,
                "encrypt",
                "nip44_encrypt",
                encrypt.clone()
            ))
            .as_deref(),
            Some("Permission denied"),
            "a permission it asked for but was not approved is refused"
        );

        let stranger = nostr_sdk::Keys::generate();
        let stranger_client = listening(&mobile, &bunker_url, &stranger, bunker);
        assert_eq!(
            error_of(ask(
                &stranger_client,
                &stranger,
                "stolen-secret",
                "connect",
                serde_json::json!([bunker.to_hex(), CLIENT_SECRET]),
            ))
            .as_deref(),
            Some("Permission denied"),
            "the client's secret is not a connect secret"
        );

        let wait_for = |running: &tokio::task::JoinHandle<()>| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !running.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            running.is_finished()
        };
        starter.stop_bunker();
        assert!(wait_for(&running));
        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (restored, running) =
            serve_for_nostrconnect(&mobile, &restarter, &bunker_url, None, &prompts);
        assert_eq!(restored, bunker, "a restart keeps the transport key");
        assert!(
            mobile
                .runtime
                .block_on(sign_over_relay(&client, &app, bunker, "restored"))
                .is_some(),
            "a restart restores the client's grant and rejoins its relay"
        );
        assert_eq!(
            error_of(ask(
                &client,
                &app,
                "encrypt-again",
                "nip44_encrypt",
                encrypt.clone()
            ))
            .as_deref(),
            Some("Permission denied"),
            "a restart restores only what was approved"
        );
        let on_bunker_relay = listening(&mobile, &bunker_url, &app, bunker);

        BunkerHandler::new(Arc::clone(&mobile))
            .revoke_client(app.public_key().to_hex(), None)
            .unwrap();
        assert!(wait_for(&running), "the revoke stops the bunker");
        assert!(!is_listed(&storage, &app.public_key()));
        assert!(stored_config(&storage).nostrconnect_relays.is_empty());
        assert!(!restored_clients(&mobile).contains(&app.public_key().to_hex()));

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (again, _) = serve_for_nostrconnect(&mobile, &restarter, &bunker_url, None, &prompts);
        assert_eq!(again, bunker);
        let unsigned = serde_json::json!({
            "kind": 1,
            "content": "revoked",
            "tags": [],
            "created_at": nostr_sdk::Timestamp::now().as_secs(),
        });
        assert_eq!(
            error_of(mobile.runtime.block_on(ask_over_relay(
                &on_bunker_relay,
                &app,
                again,
                "revoked",
                "sign_event",
                serde_json::json!([serde_json::to_string(&unsigned).unwrap()]),
            )))
            .as_deref(),
            Some("Permission denied"),
            "the revoked client cannot sign"
        );
        restarter.stop_bunker();
        for c in [client, stranger_client, on_bunker_relay] {
            mobile.runtime.block_on(c.disconnect());
        }
    }

    // An accept grants what the request asked for, narrowed by the approval
    // but never widened by it. A request that asks for nothing asks for the
    // bunker's connect grant, as a `connect` that names nothing does.
    #[test]
    fn an_accept_grants_no_more_than_the_request_asked_for() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let granted = |client: &PublicKey| {
            let engine = starter.live_handler(&group()).unwrap();
            mobile
                .runtime
                .block_on(engine.list_clients())
                .into_iter()
                .find(|app| app.pubkey == *client)
                .map(|app| app.permissions)
        };

        let cases = [
            (
                "",
                None,
                Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT,
            ),
            ("", Some("get_public_key"), Permission::GET_PUBLIC_KEY),
            (
                "nip44_encrypt",
                None,
                Permission::GET_PUBLIC_KEY | Permission::NIP44_ENCRYPT,
            ),
            (
                "nip44_encrypt",
                Some("sign_event,nip44_encrypt"),
                Permission::GET_PUBLIC_KEY | Permission::NIP44_ENCRYPT,
            ),
        ];
        for (requested, approved, expected) in cases {
            let client = nostr_sdk::Keys::generate().public_key();
            starter
                .accept_nostrconnect(
                    nostrconnect_uri(&client, &[&client_url], requested),
                    approved.map(str::to_owned),
                    None,
                )
                .unwrap();
            assert_eq!(
                granted(&client),
                Some(expected),
                "{requested:?} {approved:?}"
            );
        }
        starter.stop_bunker();
    }

    // The prompt shows what an accept as asked grants: kinds and unknown
    // methods dropped, get_public_key added, and the connect grant for a
    // request naming nothing, with or without a running bunker.
    #[test]
    fn a_parsed_nostrconnect_request_names_what_an_accept_grants() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let parse = |perms| {
            starter
                .parse_nostrconnect(nostrconnect_uri(
                    &client,
                    &["wss://relay.example.com"],
                    perms,
                ))
                .unwrap()
        };
        let info = parse("sign_event:1,bogus");
        assert_eq!(
            info.requested_permissions.as_deref(),
            Some("sign_event:1,bogus")
        );
        assert_eq!(info.granted_methods, ["get_public_key", "sign_event"]);
        let connect_grant: Vec<String> = BUNKER_CONNECT_GRANT
            .method_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(connect_grant, ["get_public_key", "sign_event"]);
        assert_eq!(parse("").granted_methods, connect_grant);
        assert_eq!(parse(" , ").granted_methods, connect_grant);
    }

    // What a parse said an accept as asked grants is what the accept grants.
    #[test]
    fn an_accept_as_asked_grants_what_the_parse_named() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        for perms in ["sign_event:1,bogus", "", "nip44_encrypt,nip04_decrypt"] {
            let client = nostr_sdk::Keys::generate().public_key();
            let uri = nostrconnect_uri(&client, &[&client_url], perms);
            let named = starter
                .parse_nostrconnect(uri.clone())
                .unwrap()
                .granted_methods;
            starter.accept_nostrconnect(uri, None, None).unwrap();
            let engine = starter.live_handler(&group()).unwrap();
            let granted = mobile
                .runtime
                .block_on(engine.list_clients())
                .into_iter()
                .find(|app| app.pubkey == client)
                .map(|app| app.permissions)
                .unwrap();
            assert_eq!(granted.method_names(), named, "{perms:?}");
        }
        starter.stop_bunker();
    }

    // A revoke-all and an accept, in either order or at once, leave the
    // client unauthorized; one that comes first leaves nothing to accept on.
    #[test]
    fn a_revoke_all_alongside_an_accept_leaves_the_client_unauthorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let first = nostr_sdk::Keys::generate().public_key();
        starter.revoke_all_clients(None).unwrap();
        assert!(matches!(
            starter.accept_nostrconnect(nostrconnect_uri(&first, &[&client_url], ""), None, None),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(!is_listed(&storage, &first));

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let second = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(nostrconnect_uri(&second, &[&client_url], ""), None, None)
            .unwrap();
        assert!(is_listed(&storage, &second));
        starter.revoke_all_clients(None).unwrap();
        assert!(!is_listed(&storage, &second));
        assert!(!engine_lists(&starter, &second));

        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let third = nostr_sdk::Keys::generate().public_key();
        let accepting = {
            let starter = Arc::clone(&starter);
            let uri = nostrconnect_uri(&third, &[&client_url], "");
            std::thread::spawn(move || starter.accept_nostrconnect(uri, None, None))
        };
        let revoking = {
            let starter = Arc::clone(&starter);
            std::thread::spawn(move || starter.revoke_all_clients(None))
        };
        revoking.join().unwrap().unwrap();
        let _ = accepting.join().unwrap();
        assert!(!is_listed(&storage, &third), "the race left it authorized");
        assert!(!engine_lists(&starter, &third));
    }

    /// Whether a test relay accepts an event, refuses it, or (`None`) holds
    /// its OK forever.
    type Admit = Box<dyn Fn(&nostr_sdk::Event) -> Option<bool> + Send + Sync>;

    /// A relay write policy that answers `admit` for each event it is sent,
    /// counting those it holds.
    struct Admits {
        admit: Admit,
        held: Arc<AtomicUsize>,
    }

    impl nostr_relay_builder::prelude::WritePolicy for Admits {
        fn admit_event<'a>(
            &'a self,
            event: &'a nostr_sdk::Event,
            _addr: &'a std::net::SocketAddr,
        ) -> nostr_relay_builder::prelude::BoxedFuture<'a, nostr_relay_builder::prelude::PolicyResult>
        {
            use nostr_relay_builder::prelude::PolicyResult;
            let decision = (self.admit)(event);
            Box::pin(async move {
                match decision {
                    Some(true) => PolicyResult::Accept,
                    Some(false) => PolicyResult::Reject("refused".into()),
                    None => {
                        self.held.fetch_add(1, Ordering::AcqRel);
                        std::future::pending().await
                    }
                }
            })
        }
    }

    impl std::fmt::Debug for Admits {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Admits").finish_non_exhaustive()
        }
    }

    fn policy_relay(
        mobile: &KeepMobile,
        admit: impl Fn(&nostr_sdk::Event) -> Option<bool> + Send + Sync + 'static,
    ) -> (nostr_relay_builder::LocalRelay, String, Arc<AtomicUsize>) {
        let held = Arc::new(AtomicUsize::new(0));
        let relay = nostr_relay_builder::LocalRelay::new(
            nostr_relay_builder::RelayBuilder::default().write_policy(Admits {
                admit: Box::new(admit),
                held: Arc::clone(&held),
            }),
        );
        mobile.runtime.block_on(relay.run()).unwrap();
        let url = mobile.runtime.block_on(relay.url()).to_string();
        (relay, url, held)
    }

    /// A loopback listener taking every connection, holding each open or
    /// closing it at once, and calling `on_accept` for each. Dropping it
    /// stops its thread and closes the connections it held.
    struct TestListener {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl TestListener {
        fn spawn(hold: bool, on_accept: impl Fn() + Send + 'static) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stopping = Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                let mut held = Vec::new();
                while !stopping.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            on_accept();
                            if hold {
                                held.push(stream);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                thread: Some(thread),
            }
        }

        fn url(&self) -> String {
            format!("ws://{}", self.addr)
        }
    }

    impl Drop for TestListener {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    /// A loopback relay whose host accepts the connection and never answers
    /// the handshake, until the fixture is dropped.
    fn hanging_relay() -> TestListener {
        TestListener::spawn(true, || {})
    }

    // A client's relays carry only its own responses: one that holds every
    // OK after the connect response sees no response to another client, and
    // does not slow that client's requests.
    #[test]
    fn a_stalling_client_relay_does_not_hold_up_another_clients_responses() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, _running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);

        let staller = nostr_sdk::Keys::generate();
        let staller_pk = staller.public_key();
        let (_stalling, stalling_url, held) = policy_relay(&mobile, move |event| {
            event
                .tags
                .public_keys()
                .any(|pk| *pk == staller_pk)
                .then_some(true)
        });
        starter
            .accept_nostrconnect(
                nostrconnect_uri(&staller_pk, &[&stalling_url], ""),
                None,
                None,
            )
            .unwrap();

        let other = nostr_sdk::Keys::generate();
        let (_other_relay, other_url) = mock_relay(&mobile);
        let other_client = listening(&mobile, &other_url, &other, bunker);
        starter
            .accept_nostrconnect(
                nostrconnect_uri(&other.public_key(), &[&other_url], ""),
                None,
                None,
            )
            .unwrap();

        let started = std::time::Instant::now();
        for id in ["first", "second", "third"] {
            let answer = mobile.runtime.block_on(ask_over_relay(
                &other_client,
                &other,
                bunker,
                id,
                "get_public_key",
                serde_json::json!([]),
            ));
            assert!(
                answer.is_some_and(|a| a.get("result").is_some()),
                "request {id} was answered"
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the other client waited on the stalling relay"
        );
        assert_eq!(
            held.load(Ordering::Acquire),
            0,
            "another client's response reached the stalling relay"
        );
        starter.stop_bunker();
        mobile.runtime.block_on(other_client.disconnect());
    }

    // An accept whose response no relay takes leaves the client unauthorized
    // and drops the relay it joined from the bunker's pool.
    #[test]
    fn a_failed_accept_drops_the_relays_it_joined() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let (_refusing, refusing_url, _) = policy_relay(&mobile, |_| Some(false));
        let client = nostr_sdk::Keys::generate().public_key();

        assert!(matches!(
            starter.accept_nostrconnect(nostrconnect_uri(&client, &[&refusing_url], ""), None, None),
            Err(KeepMobileError::NetworkError { ref msg })
                if msg.contains("no relay accepted the connect response")
        ));
        assert!(!is_listed(&storage, &client));
        assert!(!engine_lists(&starter, &client));
        let live = starter.relays.lock().unwrap().clone().unwrap();
        assert!(!mobile.runtime.block_on(live.relays.holds(&refusing_url)));
        assert!(
            mobile.runtime.block_on(live.relays.holds(&bunker_url)),
            "the bunker's own relay stays"
        );
        starter.stop_bunker();
    }

    /// Accepts on `starter` from another thread with one relay that answers
    /// and one whose handshake hangs, so the accept is dialing for a while.
    fn accept_while_dialing(
        starter: &Arc<BunkerHandler>,
        client: PublicKey,
        reachable: &str,
    ) -> std::thread::JoinHandle<Result<(), KeepMobileError>> {
        let starter = Arc::clone(starter);
        let hanging = hanging_relay();
        let uri = nostrconnect_uri(&client, &[&hanging.url(), reachable], "");
        let accepting = std::thread::spawn(move || {
            let accepted = starter.accept_nostrconnect(uri, None, None);
            drop(hanging);
            accepted
        });
        std::thread::sleep(Duration::from_millis(500));
        assert!(!accepting.is_finished(), "the accept is still dialing");
        accepting
    }

    // A revoke does not wait for an accept dialing the client's relays, and
    // the accept, finding the bunker it would register with revoked, or
    // stopped, refuses. The task that ran the server lets go of its pool.
    #[test]
    fn a_revoke_or_stop_during_an_accept_is_not_held_up_and_refuses_it() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);

        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        let accepting = accept_while_dialing(&starter, client, &client_url);
        let revoking = std::time::Instant::now();
        BunkerHandler::new(Arc::clone(&mobile))
            .revoke_all_clients(None)
            .unwrap();
        assert!(
            revoking.elapsed() < Duration::from_secs(2),
            "the revoke waited on the accept"
        );
        assert!(matches!(
            accepting.join().unwrap(),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(!is_listed(&storage, &client));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !running.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(running.is_finished());
        assert!(starter.relays.lock().unwrap().is_none());

        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let accepting = accept_while_dialing(&starter, client, &client_url);
        starter.stop_bunker();
        assert!(matches!(
            accepting.join().unwrap(),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(!is_listed(&storage, &client));
        assert!(!engine_lists(&starter, &client));
    }

    // Accepting a client already authorized is refused, and leaves its grant
    // as it was rather than replacing or revoking it.
    #[test]
    fn accepting_an_authorized_client_again_is_refused_and_keeps_its_grant() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, _running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let app = nostr_sdk::Keys::generate();
        let client = listening(&mobile, &client_url, &app, bunker);
        let uri = nostrconnect_uri(&app.public_key(), &[&client_url], "sign_event:1");
        assert!(
            !starter
                .parse_nostrconnect(uri.clone())
                .unwrap()
                .already_connected
        );
        starter
            .accept_nostrconnect(uri.clone(), Some("sign_event:1".into()), None)
            .unwrap();

        assert!(
            starter
                .parse_nostrconnect(uri.clone())
                .unwrap()
                .already_connected
        );
        assert!(matches!(
            starter.accept_nostrconnect(uri, Some("nip44_encrypt".into()), None),
            Err(KeepMobileError::AlreadyAuthorized)
        ));
        assert!(is_listed(&storage, &app.public_key()));
        assert!(engine_lists(&starter, &app.public_key()));
        assert!(
            mobile
                .runtime
                .block_on(sign_over_relay(&client, &app, bunker, "still-granted"))
                .is_some(),
            "the grant it had still signs"
        );
        let encrypt = serde_json::json!([nostr_sdk::Keys::generate().public_key().to_hex(), "x"]);
        assert_eq!(
            error_of(mobile.runtime.block_on(ask_over_relay(
                &client,
                &app,
                bunker,
                "encrypt",
                "nip44_encrypt",
                encrypt
            )))
            .as_deref(),
            Some("Permission denied"),
            "the refused accept did not widen the grant"
        );
        starter.stop_bunker();
        mobile.runtime.block_on(client.disconnect());
    }

    // Invalid relays and any past the tenth are dropped from a request, and
    // one left with none is refused before anything is registered.
    #[test]
    fn a_nostrconnect_request_keeps_only_usable_relays() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();

        let many: Vec<String> = (0..15)
            .map(|i| format!("wss://relay{i}.example.com"))
            .collect();
        let mut relays: Vec<&str> = vec!["https://relay.example.com", "not a url", "wss://"];
        relays.extend(many.iter().map(String::as_str));
        let info = handler
            .parse_nostrconnect(nostrconnect_uri(&client, &relays, ""))
            .unwrap();
        assert_eq!(info.relays.len(), 10);
        assert!(info.relays.iter().all(|r| r.starts_with("wss://relay")));

        let unusable = nostrconnect_uri(&client, &["https://relay.example.com", "not a url"], "");
        assert!(matches!(
            handler.parse_nostrconnect(unusable.clone()),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert!(matches!(
            handler.accept_nostrconnect(unusable, None, None),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert!(!is_listed(&storage, &client));
    }

    // Accepting with the bunker stopped is a typed refusal the app can turn
    // into a prompt to start it.
    #[test]
    fn accepting_with_the_bunker_stopped_asks_for_a_start() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let client = nostr_sdk::Keys::generate().public_key();
        let uri = nostrconnect_uri(&client, &["wss://relay.example.com"], "");
        assert!(matches!(
            BunkerHandler::new(Arc::clone(&mobile)).accept_nostrconnect(uri, None, None),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(!is_listed(&storage, &client));
    }

    // The client's relays are held to the bunker's pinning: under strict
    // pinning an unpinned one is refused without being dialed, and a pinned
    // one whose check cannot complete is probed and dialed only through the
    // bunker's proxy, and refused when unreached. Neither registers the
    // client. A pinned relay presenting another key would need a TLS relay
    // to test against, which these tests have none of; `verify_and_pin_relays`
    // refuses that mismatch for the bunker's own relays and this path calls
    // it unchanged.
    #[test]
    fn a_client_relay_that_fails_its_pin_check_is_refused() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (dialed_tx, dialed) = std::sync::mpsc::channel();
        let proxy = TestListener::spawn(false, move || {
            let _ = dialed_tx.send(());
        });
        let proxy_addr = proxy.addr;
        mobile
            .stage_certificate_pin("pinned.example.com".into(), hex::encode([1u8; 32]))
            .unwrap();
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, Some(proxy_addr), &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        crate::persistence::persist_strict_pin_config(
            &storage,
            crate::STRICT_PIN_CONFIG_STORAGE_KEY,
            &crate::persistence::StoredStrictPinConfig { enabled: true },
        )
        .unwrap();
        let no_relay_passed = |result: Result<(), KeepMobileError>| {
            matches!(
                result,
                Err(KeepMobileError::NetworkError { ref msg })
                    if msg.contains("No relays passed TLS certificate verification")
            )
        };
        let unpinned = nostrconnect_uri(&client, &["wss://unpinned.example.com"], "");
        assert!(no_relay_passed(
            starter.accept_nostrconnect(unpinned, None, None)
        ));
        assert!(dialed.try_recv().is_err(), "an unpinned relay was dialed");

        crate::persistence::persist_strict_pin_config(
            &storage,
            crate::STRICT_PIN_CONFIG_STORAGE_KEY,
            &crate::persistence::StoredStrictPinConfig { enabled: false },
        )
        .unwrap();
        // The probe through the proxy cannot confirm the pin, so the relay
        // is refused rather than joined.
        let pinned = nostrconnect_uri(&client, &["wss://pinned.example.com"], "");
        assert!(no_relay_passed(
            starter.accept_nostrconnect(pinned, None, None)
        ));
        dialed
            .recv_timeout(Duration::from_secs(10))
            .expect("the pinned relay is checked through the bunker's proxy");
        assert!(
            dialed.recv_timeout(Duration::from_millis(500)).is_err(),
            "the relay whose pin was not confirmed was joined through the proxy"
        );

        assert!(!is_listed(&storage, &client));
        assert!(!engine_lists(&starter, &client));
        starter.stop_bunker();
    }

    // Waiting on `cert_pin_lock` counts against an accept's deadline, so a
    // start holding it cannot keep an accept past it.
    #[test]
    fn the_cert_pin_lock_is_waited_for_only_until_the_deadline() {
        let lock = std::sync::Mutex::new(());
        let held = lock.lock().unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(
            lock_by(&lock, started + Duration::from_millis(100)),
            Err(KeepMobileError::Timeout)
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(held);
        assert!(lock_by(
            &lock,
            std::time::Instant::now() + Duration::from_millis(100)
        )
        .is_ok());
    }

    // An accept rolling back removes its own listing, but not one a later
    // accept made after a revoke took its own out.
    #[test]
    fn an_accept_rolling_back_keeps_a_later_accepts_listing() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, _) = engine_knowing(&client);

        let first = handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        handler.revoke_client(client.to_hex(), None).unwrap();
        assert!(!is_listed(&storage, &client));
        let second = handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        unauthorize_now(&handler, &engine, &client, first);
        assert!(
            is_listed(&storage, &client),
            "the earlier accept's rollback removed the later listing"
        );

        unauthorize_now(&handler, &engine, &client, second);
        assert!(
            !is_listed(&storage, &client),
            "a rollback with no replacement removes its own listing"
        );
    }

    // A stop clears the relay pool slot only when it holds the server being
    // stopped, and leaves another server's publication in place.
    #[test]
    fn a_stop_leaves_another_servers_relays_published() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        // Never run, so no server task can clear the slot under test.
        let replacement = Arc::new(AtomicBool::new(true));
        let mut server =
            nostrconnect_server(&mobile, &starter, &bunker_url, &prompts, &replacement);
        let generation = *mobile.live_generation.borrow();
        starter.publish_relays(
            &server,
            None,
            false,
            generation,
            &replacement,
            &test_scope(&mobile),
            &group(),
        );

        let older = Arc::new(AtomicBool::new(true));
        *starter.serving.lock().unwrap() = Arc::clone(&older);
        starter.stop_bunker();
        assert!(!older.load(Ordering::Acquire));
        assert!(
            starter.relays.lock().unwrap().is_some(),
            "the stop cleared another server's relays"
        );

        *starter.serving.lock().unwrap() = replacement;
        starter.stop_bunker();
        assert!(starter.relays.lock().unwrap().is_none());
        mobile.runtime.block_on(server.stop());
    }

    // A duplicate accept that passed the unlocked check before the first
    // registered is refused under the start lock, and leaves the route the
    // first one installed: the client still hears its responses on its own
    // relay.
    #[test]
    fn a_refused_duplicate_accept_keeps_the_first_accepts_route() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let slow_relay = mobile
            .runtime
            .block_on(nostr_relay_builder::MockRelay::run_with_opts(
                nostr_relay_builder::prelude::RelayTestOptions {
                    unresponsive_connection: Some(Duration::from_secs(1)),
                    send_random_events: false,
                },
            ))
            .unwrap();
        let slow_url = mobile.runtime.block_on(slow_relay.url()).to_string();
        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        let (bunker, _running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let app = nostr_sdk::Keys::generate();
        let client = listening(&mobile, &client_url, &app, bunker);

        let first = {
            let starter = Arc::clone(&starter);
            let uri = nostrconnect_uri(&app.public_key(), &[&slow_url, &client_url], "");
            std::thread::spawn(move || starter.accept_nostrconnect(uri, None, None))
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(!first.is_finished(), "the first accept is still dialing");
        let duplicate = {
            let starter = Arc::clone(&starter);
            let uri = nostrconnect_uri(&app.public_key(), &[&client_url], "");
            std::thread::spawn(move || starter.accept_nostrconnect(uri, None, None))
        };
        first.join().unwrap().unwrap();
        assert!(matches!(
            duplicate.join().unwrap(),
            Err(KeepMobileError::AlreadyAuthorized)
        ));
        assert!(is_listed(&storage, &app.public_key()));

        let answer = mobile.runtime.block_on(ask_over_relay(
            &client,
            &app,
            bunker,
            "after-duplicate",
            "get_public_key",
            serde_json::json!([]),
        ));
        assert!(
            answer.is_some_and(|a| a.get("result").is_some()),
            "the refused duplicate dropped the first accept's route"
        );
        starter.stop_bunker();
        mobile.runtime.block_on(client.disconnect());
    }

    // An accept succeeds as soon as one relay takes the connect response,
    // and does not wait on another that holds its OK, so it cannot be rolled
    // back for that relay once the client has the response.
    #[test]
    fn an_accept_does_not_wait_on_a_relay_holding_its_ok() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let (_holding, holding_url, held) = policy_relay(&mobile, |_| None);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        let started = std::time::Instant::now();
        starter
            .accept_nostrconnect(
                nostrconnect_uri(&client, &[&holding_url, &client_url], ""),
                None,
                None,
            )
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the accept waited on the relay holding its OK"
        );
        assert!(is_listed(&storage, &client));
        assert!(engine_lists(&starter, &client));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while held.load(Ordering::Acquire) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            held.load(Ordering::Acquire) > 0,
            "the response was sent to the holding relay too"
        );
        starter.stop_bunker();
    }

    // The eight-character secret NIP-46 gives as its example is read for the
    // prompt and echoed back to the client unchanged.
    #[test]
    fn a_short_nostrconnect_secret_is_accepted_and_echoed() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, _running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let app = nostr_sdk::Keys::generate();
        let uri = nostrconnect_uri(&app.public_key(), &[&client_url], "")
            .replace(CLIENT_SECRET, "0s8j2djs");
        starter.parse_nostrconnect(uri.clone()).unwrap();

        let client = listening(&mobile, &client_url, &app, bunker);
        let mut notifications = client.notifications();
        starter.accept_nostrconnect(uri, None, None).unwrap();
        let answer = connect_response(&mobile, &mut notifications, &app, bunker)
            .expect("the connect response reaches the client's relay");
        assert_eq!(
            answer.get("result").and_then(|v| v.as_str()),
            Some("0s8j2djs")
        );
        starter.stop_bunker();
        mobile.runtime.block_on(client.disconnect());
    }

    // Waiting on the start lock counts against an accept's deadline: one
    // that cannot take it in time times out, registers nothing and drops the
    // relays it joined.
    #[test]
    fn an_accept_waits_for_the_start_lock_only_until_its_deadline() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        let held = mobile.bunker_start_lock.lock().unwrap();
        let (done_tx, done) = std::sync::mpsc::channel();
        let accepting = {
            let starter = Arc::clone(&starter);
            let uri = nostrconnect_uri(&client, &[&client_url], "");
            std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let result = starter.accept_nostrconnect_by(uri, None, None, deadline);
                let _ = done_tx.send(());
                result
            })
        };
        let finished = done.recv_timeout(Duration::from_secs(10)).is_ok();
        drop(held);
        assert!(
            finished,
            "the accept waited on the start lock past its deadline"
        );
        assert!(matches!(
            accepting.join().unwrap(),
            Err(KeepMobileError::Timeout)
        ));
        assert!(!is_listed(&storage, &client));
        assert!(!engine_lists(&starter, &client));
        let live = starter.relays.lock().unwrap().clone().unwrap();
        assert!(!mobile.runtime.block_on(live.relays.holds(&client_url)));
        starter.stop_bunker();
    }

    // A failed accept whose rollback cannot take the start lock returns
    // within its deadline and the rollback's grace, the original error
    // reported, with the client revoked and its relays dropped meanwhile.
    // Once the lock is let go the rollback finishes: the client is unlisted
    // and unmarked, and its grant is dropped.
    #[test]
    fn a_rollback_held_up_by_the_start_lock_finishes_after_the_accept_returns() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let client = nostr_sdk::Keys::generate().public_key();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(Some(released));
        let locking = Arc::downgrade(&mobile);
        let (_refusing, refusing_url, _) = policy_relay(&mobile, move |_| {
            let released = released.lock().unwrap().take();
            if let (Some(mobile), Some(released)) = (locking.upgrade(), released) {
                persist_grants(&mobile, &[client]);
                let (locked_tx, locked) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let _held = mobile.bunker_start_lock.lock().unwrap();
                    let _ = locked_tx.send(());
                    let _ = released.recv();
                });
                locked.recv().unwrap();
            }
            Some(false)
        });
        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);

        let timeout = Duration::from_secs(3);
        let started = std::time::Instant::now();
        let (done_tx, done) = std::sync::mpsc::channel();
        let accepting = {
            let starter = Arc::clone(&starter);
            let uri = nostrconnect_uri(&client, &[&refusing_url], "");
            std::thread::spawn(move || {
                let result = starter.accept_nostrconnect_by(
                    uri,
                    None,
                    None,
                    std::time::Instant::now() + timeout,
                );
                let _ = done_tx.send(());
                result
            })
        };
        let finished = done.recv_timeout(Duration::from_secs(10)).is_ok();
        let elapsed = started.elapsed();
        let live = starter.relays.lock().unwrap().clone().unwrap();
        let relays_kept = mobile.runtime.block_on(live.relays.holds(&refusing_url));
        let served = engine_lists(&starter, &client);
        let unlisted = !is_listed(&storage, &client);
        drop(release);
        assert!(
            finished,
            "the rollback waited on the start lock past the accept's deadline"
        );
        assert!(elapsed < timeout + NOSTRCONNECT_ROLLBACK_GRACE + Duration::from_millis(500));
        assert!(matches!(
            accepting.join().unwrap(),
            Err(KeepMobileError::NetworkError { ref msg })
                if msg.contains("no relay accepted the connect response")
        ));
        assert!(!served, "the client could sign while its rollback waited");
        assert!(
            !relays_kept,
            "the joined relay was held while the rollback waited"
        );
        assert!(!unlisted, "the unlist was written without the start lock");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while is_listed(&storage, &client) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!is_listed(&storage, &client), "the rollback never finished");
        drop(mobile.bunker_start_lock.lock().unwrap());
        assert!(stored_config(&storage).unsettled_nostrconnect.is_empty());
        assert!(!restored_clients(&mobile).contains(&client.to_hex()));
        assert!(!engine_lists(&starter, &client));
        assert!(!mobile
            .nostrconnect_listings
            .lock()
            .unwrap()
            .contains_key(&(group(), client)));
        starter.stop_bunker();
    }

    // A rollback that revoked the client but could not write the unlist
    // keeps the listing its own, so once storage recovers an accept of the
    // client again finishes the unlist rather than being refused as a
    // duplicate.
    #[test]
    fn a_retried_accept_finishes_an_unlist_its_rollback_could_not_write() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let failing = Arc::clone(&mem);
        let (_refusing, refusing_url, _) = policy_relay(&mobile, move |_| {
            *failing.fail_writes_to.lock().unwrap() = Some(bunker_key());
            Some(false)
        });
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        assert!(matches!(
            starter.accept_nostrconnect(
                nostrconnect_uri(&client, &[&refusing_url], ""),
                None,
                None
            ),
            Err(KeepMobileError::NetworkError { .. })
        ));
        *mem.fail_writes_to.lock().unwrap() = None;
        assert!(is_listed(&storage, &client), "the unlist write failed");
        assert!(!engine_lists(&starter, &client));
        assert!(
            !starter
                .parse_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""))
                .unwrap()
                .already_connected,
            "a retry can finish the unlist, so the client is not reported connected"
        );

        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .expect("the retry finishes the unlist and accepts");
        assert!(is_listed(&storage, &client));
        assert!(engine_lists(&starter, &client));
        starter.stop_bunker();
    }

    // A bunker torn down while its response is refused is reported as not
    // running, which the app can offer a start for, rather than as the
    // send's error, and the client is left unauthorized.
    #[test]
    fn a_failed_send_on_a_stopped_bunker_asks_for_a_start() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let tearing = Arc::downgrade(&mobile);
        let (_refusing, refusing_url, _) = policy_relay(&mobile, move |_| {
            if let Some(mobile) = tearing.upgrade() {
                mobile
                    .live_generation
                    .send_modify(|generation| *generation = generation.wrapping_add(1));
            }
            Some(false)
        });
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        assert!(matches!(
            starter.accept_nostrconnect(
                nostrconnect_uri(&client, &[&refusing_url], ""),
                None,
                None
            ),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(!is_listed(&storage, &client));
    }

    // A server started while an accept was pending restores the grant the
    // client was given meanwhile, since the client is listed. The accept's
    // rollback revokes it there too and drops the stored grant, so the
    // client is left unauthorized on every server.
    #[test]
    fn a_rolled_back_accept_leaves_no_grant_on_a_replacement_server() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let (accepted_on, _) = engine_knowing(&client);
        let listing = handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        persist_grants(&mobile, &[client]);

        let replacement = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &replacement, &bunker_url, None, &prompts);
        assert!(
            engine_lists(&replacement, &client),
            "the replacement restored the grant"
        );

        unauthorize_now(&handler, &accepted_on, &client, listing);
        assert!(
            !engine_lists(&replacement, &client),
            "the replacement still serves the client"
        );
        assert!(!restored_clients(&mobile).contains(&client.to_hex()));
        assert!(!is_listed(&storage, &client));
        replacement.stop_bunker();
    }

    // A config save made from a read older than an accept, or than its
    // rollback, is refused, so it neither drops the accepted client nor
    // lists again one the rollback unlisted. One from a fresh read saves.
    #[test]
    fn a_config_save_from_an_older_read_is_refused() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let ordinary = nostr_sdk::Keys::generate().public_key().to_hex();
        set_listed(&mobile, vec![ordinary.clone()]);
        let before_accept = mobile.get_bunker_config().unwrap();

        let client = nostr_sdk::Keys::generate().public_key();
        let listing = handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        let during_accept = mobile.get_bunker_config().unwrap();
        let stale = crate::BunkerConfigInfo {
            enabled: !before_accept.enabled,
            authorized_clients: before_accept.authorized_clients.clone(),
            revision: before_accept.revision,
            account: None,
        };
        assert!(matches!(
            mobile.save_bunker_config(stale),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert_eq!(
            stored_config(&storage).authorized_clients,
            vec![ordinary.clone(), client.to_hex()],
            "the save dropped the accepted client"
        );

        unauthorize_now(&handler, &engine_knowing(&client).0, &client, listing);
        assert!(!is_listed(&storage, &client));
        assert!(matches!(
            mobile.save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: during_accept.authorized_clients.clone(),
                revision: during_accept.revision,
                account: None,
            }),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(
            !is_listed(&storage, &client),
            "the save listed the rolled back client again"
        );

        let fresh = mobile.get_bunker_config().unwrap();
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: !fresh.enabled,
                authorized_clients: fresh.authorized_clients.clone(),
                revision: fresh.revision,
                account: None,
            })
            .unwrap();
        assert_eq!(stored_config(&storage).enabled, !fresh.enabled);
        assert_eq!(stored_config(&storage).authorized_clients, vec![ordinary]);
    }

    // A save that only toggles the bunker moves the revision too, so a save
    // from a read before it cannot undo the toggle.
    #[test]
    fn a_toggle_only_save_refuses_a_save_from_an_older_read() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        set_listed(
            &mobile,
            vec![nostr_sdk::Keys::generate().public_key().to_hex()],
        );
        let read = mobile.get_bunker_config().unwrap();

        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: !read.enabled,
                authorized_clients: read.authorized_clients.clone(),
                revision: read.revision,
                account: None,
            })
            .unwrap();
        assert_ne!(
            stored_config(&storage).client_list_revision,
            read.revision.unwrap()
        );
        assert!(matches!(
            mobile.save_bunker_config(crate::BunkerConfigInfo {
                enabled: read.enabled,
                authorized_clients: read.authorized_clients.clone(),
                revision: read.revision,
                account: None,
            }),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert_eq!(stored_config(&storage).enabled, !read.enabled);
    }

    // A client the running engine has registered but the list does not hold
    // reads as connected, and an accept of it is refused without listing it.
    #[test]
    fn a_client_registered_but_unlisted_is_already_authorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_bunker, _running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        let engine = starter.live_handler(&group()).expect("bunker running");
        mobile
            .runtime
            .block_on(engine.register_nostrconnect_client(client, "app".into(), None, None))
            .unwrap();
        assert!(engine_lists(&starter, &client));
        assert!(!is_listed(&storage, &client));

        let uri = nostrconnect_uri(&client, &[&client_url], "");
        assert!(
            starter
                .parse_nostrconnect(uri.clone())
                .unwrap()
                .already_connected
        );
        assert!(matches!(
            starter.accept_nostrconnect(uri, None, None),
            Err(KeepMobileError::AlreadyAuthorized)
        ));
        assert!(!is_listed(&storage, &client));
        starter.stop_bunker();
    }

    // A client already listed reads as connected before the user is asked,
    // with the bunker stopped too, and the read writes nothing.
    #[test]
    fn parsing_a_request_from_a_listed_client_says_it_is_connected() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let listed = nostr_sdk::Keys::generate().public_key();
        let other = nostr_sdk::Keys::generate().public_key();
        set_listed(
            &mobile,
            vec![nostr_sdk::ToBech32::to_bech32(&listed).unwrap()],
        );
        let before = serde_json::to_string(&stored_config(&storage)).unwrap();

        let relays = ["wss://relay.example.com"];
        assert!(
            handler
                .parse_nostrconnect(nostrconnect_uri(&listed, &relays, ""))
                .unwrap()
                .already_connected
        );
        assert!(
            !handler
                .parse_nostrconnect(nostrconnect_uri(&other, &relays, ""))
                .unwrap()
                .already_connected
        );
        assert_eq!(
            serde_json::to_string(&stored_config(&storage)).unwrap(),
            before
        );
    }

    // A save that drops every client, as an account reset makes, drops one
    // an accept listed too, and the next start restores none of them.
    #[test]
    fn a_config_save_can_drop_an_accepted_client() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .unwrap();
        assert!(restored_clients(&mobile).contains(&client.to_hex()));

        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: false,
                authorized_clients: Vec::new(),
                revision: read_revision(&mobile),
                account: None,
            })
            .unwrap();
        assert!(!is_listed(&storage, &client));
        assert!(stored_config(&storage).nostrconnect_relays.is_empty());
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &bunker_url, None, &prompts);
        assert!(
            !engine_lists(&restarter, &client),
            "a start restored the dropped client"
        );
        assert!(!is_listed(&storage, &client));
        assert!(!restored_clients(&mobile).contains(&client.to_hex()));
        stop_and_wait(&restarter, &running);
    }

    // A revoke that lands while an accept of the client is still pending
    // clears its unsettled mark, so a later pairing of the same key through
    // the bunker URL stays listed across a start.
    #[test]
    fn a_revoke_during_an_accept_clears_its_unsettled_mark() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        assert!(handler.accepting(&group(), &client));

        handler.revoke_client(client.to_hex(), None).unwrap();
        assert!(stored_config(&storage).unsettled_nostrconnect.is_empty());

        set_listed(&mobile, vec![client.to_hex()]);
        {
            let _start_guard = mobile.bunker_start_lock.lock().unwrap();
            handler.finish_unsettled(&group(), None).unwrap();
        }
        assert!(
            is_listed(&storage, &client),
            "a start unlisted the paired client"
        );
    }

    // A config save that filled the list after an accept's first check
    // leaves that accept no room: listing refuses rather than overfilling.
    #[test]
    fn listing_an_accepted_client_rechecks_the_list_for_room() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let max = keep_nip46::PermissionManager::MAX_CONNECTED_APPS;
        let full: Vec<String> = (0..max)
            .map(|_| nostr_sdk::Keys::generate().public_key().to_hex())
            .collect();
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: full.clone(),
                revision: None,
                account: None,
            })
            .unwrap();

        let client = nostr_sdk::Keys::generate().public_key();
        assert!(matches!(
            handler.list_client(&group(), *mobile.live_generation.borrow(), &client, Vec::new(), "app".into()),
            Err(KeepMobileError::TooManyAuthorizedClients { max: m }) if m as usize == max
        ));
        let stored = stored_config(&storage);
        assert_eq!(stored.authorized_clients, full);
        assert!(stored.unsettled_nostrconnect.is_empty());
        assert!(!mobile
            .nostrconnect_listings
            .lock()
            .unwrap()
            .contains_key(&(group(), client)));
    }

    /// Stops the server `running` serves and waits for its task to end.
    fn stop_and_wait(handler: &BunkerHandler, running: &tokio::task::JoinHandle<()>) {
        handler.stop_bunker();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !running.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(running.is_finished());
    }

    // An accept whose rollback could write neither the grant drop nor the
    // unlist leaves its client marked unsettled on disk. Once storage
    // recovers, a start in a fresh process does not restore the grant the
    // client was given meanwhile, and finishes the rollback.
    #[test]
    fn a_rollback_that_wrote_nothing_is_finished_by_a_start_after_a_restart() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let client = nostr_sdk::Keys::generate().public_key();
        let failing = Arc::clone(&mem);
        let granting = Arc::downgrade(&mobile);
        let (_refusing, refusing_url, _) = policy_relay(&mobile, move |_| {
            if let Some(mobile) = granting.upgrade() {
                persist_grants(&mobile, &[client]);
            }
            failing.fail_every_write.store(true, Ordering::Release);
            Some(false)
        });
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);

        assert!(matches!(
            starter.accept_nostrconnect(
                nostrconnect_uri(&client, &[&refusing_url], ""),
                None,
                None
            ),
            Err(KeepMobileError::NetworkError { .. })
        ));
        mem.fail_every_write.store(false, Ordering::Release);
        assert!(is_listed(&storage, &client), "the unlist write failed");
        assert!(
            restored_clients(&mobile).contains(&client.to_hex()),
            "the grant drop failed"
        );
        stop_and_wait(&starter, &running);
        drop(starter);

        let restarted = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let restarter = BunkerHandler::new(Arc::clone(&restarted));
        let (_, running) =
            serve_for_nostrconnect(&restarted, &restarter, &bunker_url, None, &prompts);
        assert!(
            !engine_lists(&restarter, &client),
            "a start restored the grant of an accept that failed"
        );
        assert!(!is_listed(&storage, &client));
        assert!(!restored_clients(&restarted).contains(&client.to_hex()));
        assert!(stored_config(&storage).unsettled_nostrconnect.is_empty());
        stop_and_wait(&restarter, &running);
    }

    // A client whose accept succeeded keeps its grant across a restart.
    #[test]
    fn a_settled_accepts_grant_is_restored_after_a_restart() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .unwrap();
        assert!(stored_config(&storage).unsettled_nostrconnect.is_empty());
        stop_and_wait(&starter, &running);
        drop(starter);

        let restarted = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let restarter = BunkerHandler::new(Arc::clone(&restarted));
        let (_, running) =
            serve_for_nostrconnect(&restarted, &restarter, &bunker_url, None, &prompts);
        assert!(
            engine_lists(&restarter, &client),
            "the grant was not restored"
        );
        assert!(is_listed(&storage, &client));
        stop_and_wait(&restarter, &running);
    }

    /// Whether the relay pool of the server `handler` last started holds
    /// `url`.
    fn pool_holds(handler: &BunkerHandler, url: &str) -> bool {
        let live = handler.relays.lock().unwrap().clone().unwrap();
        handler.mobile.runtime.block_on(live.relays.holds(url))
    }

    fn set_nostrconnect_relays(mobile: &KeepMobile, client: &PublicKey, relays: &[&str]) {
        with_bunker_config(mobile, &group(), |stored| {
            stored.nostrconnect_relays.insert(
                client.to_hex(),
                relays.iter().map(|r| (*r).to_owned()).collect(),
            );
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();
    }

    // A start checks a client's relays with the pins already stored and
    // learns none: a relay whose certificate no longer matches its pin, and
    // one whose host has no pin, are not joined, while the client's other
    // relay still carries it. A client none of whose relays passes stays
    // listed with its grant, unreachable, and the start still succeeds.
    #[test]
    fn a_start_skips_a_client_relay_whose_pin_no_longer_matches() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (bunker, running) =
            serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let app = nostr_sdk::Keys::generate();
        let client = listening(&mobile, &client_url, &app, bunker);
        starter
            .accept_nostrconnect(
                nostrconnect_uri(&app.public_key(), &[&client_url], ""),
                None,
                None,
            )
            .unwrap();
        stop_and_wait(&starter, &running);

        mobile
            .stage_certificate_pin("changed.example.com".into(), hex::encode([1u8; 32]))
            .unwrap();
        let (changed, unpinned) = ("wss://changed.example.com/", "wss://unpinned.example.com/");
        set_nostrconnect_relays(
            &mobile,
            &app.public_key(),
            &[&client_url, changed, unpinned],
        );
        let probed = Arc::new(Mutex::new(Vec::new()));
        let mismatching = |probed: Arc<Mutex<Vec<String>>>| {
            move |relay: String, _pins, _strict, _proxy| {
                probed.lock().unwrap().push(relay.clone());
                std::future::ready(Err(keep_frost_net::FrostNetError::CertificatePinMismatch {
                    hostname: relay,
                    expected: "***".into(),
                    actual: hex::encode([2u8; 32]),
                }))
            }
        };

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_probing(
            &mobile,
            &restarter,
            &bunker_url,
            None,
            &prompts,
            mismatching(Arc::clone(&probed)),
        );
        assert_eq!(restarter.get_bunker_status(), BunkerStatus::Running);
        assert_eq!(*probed.lock().unwrap(), vec![changed.to_owned()]);
        assert!(!pool_holds(&restarter, changed));
        assert!(!pool_holds(&restarter, unpinned));
        assert!(pool_holds(&restarter, &client_url));
        assert!(
            mobile
                .runtime
                .block_on(sign_over_relay(&client, &app, bunker, "passed"))
                .is_some(),
            "the client's relay that passed is joined"
        );
        stop_and_wait(&restarter, &running);

        set_nostrconnect_relays(&mobile, &app.public_key(), &[changed, unpinned]);
        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_probing(
            &mobile,
            &restarter,
            &bunker_url,
            None,
            &prompts,
            mismatching(Arc::clone(&probed)),
        );
        assert_eq!(restarter.get_bunker_status(), BunkerStatus::Running);
        assert!(!pool_holds(&restarter, changed));
        assert!(!pool_holds(&restarter, &client_url));
        assert!(
            engine_lists(&restarter, &app.public_key()),
            "the grant was dropped"
        );
        assert!(is_listed(&storage, &app.public_key()));
        stop_and_wait(&restarter, &running);
        mobile.runtime.block_on(client.disconnect());
    }

    // A revoke of every client after a restart drops the clients' relays
    // and grants with their listing, so the next start restores none of
    // them and joins none of their relays.
    #[test]
    fn a_revoke_all_after_a_restart_leaves_nothing_to_restore() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .unwrap();
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &bunker_url, None, &prompts);
        assert!(engine_lists(&restarter, &client));
        assert!(pool_holds(&restarter, &client_url));
        restarter.revoke_all_clients(None).unwrap();
        stop_and_wait(&restarter, &running);
        let stored = stored_config(&storage);
        assert!(stored.authorized_clients.is_empty());
        assert!(stored.nostrconnect_relays.is_empty());
        assert!(restored_clients(&mobile).is_empty());

        let again = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &again, &bunker_url, None, &prompts);
        assert!(!engine_lists(&again, &client));
        assert!(!pool_holds(&again, &client_url));
        stop_and_wait(&again, &running);
    }

    // A revoke made while a start's rejoin is stuck probing a client's
    // relay does not wait for the probe, and the revoked client is not
    // routed once the probe returns.
    #[test]
    fn a_revoke_during_a_stalled_rejoin_is_not_held_up_and_wins() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .unwrap();
        stop_and_wait(&starter, &running);
        mobile
            .stage_certificate_pin("stall.example.com".into(), hex::encode([1u8; 32]))
            .unwrap();
        set_nostrconnect_relays(&mobile, &client, &["wss://stall.example.com/", &client_url]);

        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (probing_tx, probing) = std::sync::mpsc::channel();
        let probe = {
            let gate = Arc::clone(&gate);
            let probing_tx = std::sync::Mutex::new(probing_tx);
            move |_relay: String, _pins, _strict, _proxy| {
                let gate = Arc::clone(&gate);
                let _ = probing_tx.lock().unwrap().send(());
                async move {
                    let _ = gate.acquire().await;
                    Ok(())
                }
            }
        };
        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (relays, running) = std::thread::scope(|scope| {
            let starting = scope
                .spawn(|| serve_probing(&mobile, &restarter, &bunker_url, None, &prompts, probe));
            probing
                .recv_timeout(Duration::from_secs(10))
                .expect("the rejoin probes the pinned relay");
            let relays = restarter.published_relays().unwrap().relays;
            let (revoked_tx, revoked) = std::sync::mpsc::channel();
            let revoking = Arc::clone(&mobile);
            let revoker = scope.spawn(move || {
                let started = std::time::Instant::now();
                let result = BunkerHandler::new(revoking).revoke_client(client.to_hex(), None);
                let _ = revoked_tx.send(started.elapsed());
                result
            });
            let took = revoked.recv_timeout(Duration::from_secs(3));
            gate.add_permits(1);
            let took = took.expect("the revoke waited on the stalled rejoin");
            assert!(took < Duration::from_secs(3), "the revoke took {took:?}");
            revoker.join().unwrap().unwrap();
            let (_, running) = starting.join().unwrap();
            (relays, running)
        });
        assert!(
            relays.routed_relays(&client).is_empty(),
            "the revoked client was routed after the revoke"
        );
        assert!(!is_listed(&storage, &client));
        assert!(stored_config(&storage).nostrconnect_relays.is_empty());
        stop_and_wait(&restarter, &running);
    }

    // A start finishing an unsettled mark whose client is no longer listed
    // changes no listing, so a client list read before it stays current.
    // One that unlists its client moves the revision on.
    #[test]
    fn a_rollback_that_unlists_nothing_keeps_the_client_list_revision() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        with_bunker_config(&mobile, &group(), |stored| {
            stored.unsettled_nostrconnect.push(client.to_hex());
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();
        let read = mobile.get_bunker_config().unwrap();
        {
            let _start_guard = mobile.bunker_start_lock.lock().unwrap();
            handler.finish_unsettled(&group(), None).unwrap();
        }
        assert!(stored_config(&storage).unsettled_nostrconnect.is_empty());
        assert_eq!(mobile.get_bunker_config().unwrap().revision, read.revision);
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: !read.enabled,
                authorized_clients: read.authorized_clients,
                revision: read.revision,
                account: None,
            })
            .unwrap();

        let listed = nostr_sdk::Keys::generate().public_key();
        handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &listed,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        mobile.nostrconnect_listings.lock().unwrap().clear();
        let before = mobile.get_bunker_config().unwrap().revision;
        {
            let _start_guard = mobile.bunker_start_lock.lock().unwrap();
            handler.finish_unsettled(&group(), None).unwrap();
        }
        assert!(!is_listed(&storage, &listed));
        assert_ne!(mobile.get_bunker_config().unwrap().revision, before);
    }

    // An accept whose paired grant does not reach storage fails rather than
    // leave a client that would lose its grant at the next start, and is
    // rolled back: unlisted, with no relays, no mark and nothing restored.
    #[test]
    fn an_accept_whose_grant_cannot_be_stored_is_refused_and_rolled_back() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        *mem.fail_writes_to.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        let result =
            starter.accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None);
        *mem.fail_writes_to.lock().unwrap() = None;
        assert!(
            matches!(result, Err(KeepMobileError::StorageError { ref msg }) if msg.contains("could not be stored")),
            "{result:?}"
        );
        assert!(!is_listed(&storage, &client));
        let stored = stored_config(&storage);
        assert!(!stored.nostrconnect_relays.contains_key(&client.to_hex()));
        assert!(stored.unsettled_nostrconnect.is_empty());
        assert!(!engine_lists(&starter, &client));
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &bunker_url, None, &prompts);
        assert!(!engine_lists(&restarter, &client));
        assert!(!restored_clients(&mobile).contains(&client.to_hex()));
        stop_and_wait(&restarter, &running);
    }

    // A pinned relay whose probe cannot reach it, or runs out of time, is
    // still dialed, its handshake checked against the pin. One that shows
    // another key is not, nor is an unpinned one, which is never probed.
    #[test]
    fn a_start_dials_a_pinned_relay_its_probe_could_not_reach() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let mut pins = keep_frost_net::CertificatePinSet::new();
        pins.add_pin("pinned.example.com".into(), [1u8; 32]);
        let relay = "wss://pinned.example.com/";
        let deadline = || tokio::time::Instant::now() + Duration::from_millis(200);
        let may_dial_through =
            |proxy, verdict: fn() -> Result<(), keep_frost_net::FrostNetError>| {
                runtime.block_on(BunkerHandler::a_start_may_dial(
                    relay,
                    &pins,
                    false,
                    proxy,
                    deadline(),
                    &|_, _, _, _| std::future::ready(verdict()),
                ))
            };
        let may_dial = |verdict| may_dial_through(None, verdict);
        assert!(may_dial(|| Err(keep_frost_net::FrostNetError::Transport(
            "unreachable".into()
        ))));
        assert!(may_dial(|| Err(keep_frost_net::FrostNetError::Timeout(
            "slow".into()
        ))));
        assert!(may_dial(|| Ok(())));
        assert!(!may_dial(|| Err(
            keep_frost_net::FrostNetError::CertificatePinMismatch {
                hostname: "pinned.example.com".into(),
                expected: "***".into(),
                actual: hex::encode([2u8; 32]),
            }
        )));
        assert!(runtime.block_on(BunkerHandler::a_start_may_dial(
            relay,
            &pins,
            false,
            None,
            deadline(),
            &|_, _, _, _| std::future::pending(),
        )));
        let probed = AtomicBool::new(false);
        assert!(!runtime.block_on(BunkerHandler::a_start_may_dial(
            "wss://unpinned.example.com/",
            &pins,
            false,
            None,
            deadline(),
            &|_, _, _, _| {
                probed.store(true, Ordering::Release);
                std::future::ready(Ok(()))
            },
        )));
        assert!(!probed.load(Ordering::Acquire));

        // Through a proxy only a probe that confirmed the pin lets a relay
        // be dialed.
        let proxy = Some("127.0.0.1:9050".parse().unwrap());
        assert!(may_dial_through(proxy, || Ok(())));
        assert!(!may_dial_through(proxy, || Err(
            keep_frost_net::FrostNetError::Transport("unreachable".into())
        )));
        assert!(!may_dial_through(proxy, || Err(
            keep_frost_net::FrostNetError::Timeout("slow".into())
        )));
        assert!(!runtime.block_on(BunkerHandler::a_start_may_dial(
            relay,
            &pins,
            false,
            proxy,
            deadline(),
            &|_, _, _, _| std::future::pending(),
        )));
    }

    // A config save that unlists the client while its accept is sending the
    // response fails the accept, which rolls back, rather than report a
    // client that a start would not restore.
    #[test]
    fn a_save_that_unlists_an_accepting_client_fails_the_accept() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let saving = Arc::downgrade(&mobile);
        let saved = Arc::new(AtomicBool::new(false));
        let saved_once = Arc::clone(&saved);
        let (_client_relay, client_url, _) = policy_relay(&mobile, move |_| {
            if let Some(mobile) = saving.upgrade() {
                if !saved_once.swap(true, Ordering::AcqRel) {
                    mobile
                        .save_bunker_config(crate::BunkerConfigInfo {
                            enabled: true,
                            authorized_clients: Vec::new(),
                            revision: read_revision(&mobile),
                            account: None,
                        })
                        .unwrap();
                }
            }
            Some(true)
        });
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        let result =
            starter.accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None);
        assert!(saved.load(Ordering::Acquire), "the save never ran");
        assert!(
            matches!(result, Err(KeepMobileError::InvalidInput { ref msg }) if msg.contains("taken off")),
            "{result:?}"
        );
        assert!(!is_listed(&storage, &client));
        let stored = stored_config(&storage);
        assert!(stored.unsettled_nostrconnect.is_empty());
        assert!(!stored.nostrconnect_relays.contains_key(&client.to_hex()));
        assert!(!restored_clients(&mobile).contains(&client.to_hex()));
        assert!(!engine_lists(&starter, &client));
        stop_and_wait(&starter, &running);
    }

    /// Saves `clients` as the list, on a fresh read as the platform does.
    fn save_listed(mobile: &KeepMobile, clients: &[PublicKey]) {
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: clients.iter().map(PublicKey::to_hex).collect(),
                revision: read_revision(mobile),
                account: None,
            })
            .unwrap();
    }

    fn read_revision(mobile: &KeepMobile) -> Option<u64> {
        mobile.get_bunker_config().unwrap().revision
    }

    fn stored_connected_at(storage: &Arc<dyn SecureStorage>, client: &PublicKey) -> Option<u64> {
        stored_config(storage)
            .client_metadata
            .get(&client.to_hex())
            .map(|m| m.connected_at)
    }

    fn record_of(handler: &BunkerHandler, client: &PublicKey) -> BunkerClientRecord {
        handler
            .list_bunker_clients(None)
            .unwrap()
            .into_iter()
            .find(|r| r.pubkey == client.to_hex())
            .expect("the client has a record")
    }

    // A client's connected_at is written once, when it is listed, and is
    // kept across a re-save, a stop and start and a reconnect, until a
    // revoke drops it.
    #[test]
    fn a_clients_connected_at_is_set_once_until_a_revoke() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let client = nostr_sdk::Keys::generate().public_key();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let connect = |handler: &BunkerHandler| {
            let engine = handler.live_handler(&group()).expect("bunker running");
            mobile
                .runtime
                .block_on(engine.handle_connect(client, None, Some(secret.to_string()), None))
                .unwrap();
        };

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &url, None, &prompts);
        connect(&starter);
        let before = nostr_sdk::Timestamp::now().as_secs();
        save_listed(&mobile, &[client]);
        let first = stored_connected_at(&storage, &client).expect("listed with a connected_at");
        assert!(first.abs_diff(before) <= 5, "{first} is not seconds now");
        with_bunker_config(&mobile, &group(), |stored| {
            stored
                .client_metadata
                .get_mut(&client.to_hex())
                .unwrap()
                .connected_at = 1_000;
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();

        save_listed(&mobile, &[client]);
        assert_eq!(stored_connected_at(&storage, &client), Some(1_000));
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &url, None, &prompts);
        connect(&restarter);
        save_listed(&mobile, &[client]);
        assert_eq!(stored_connected_at(&storage, &client), Some(1_000));
        let record = record_of(&restarter, &client);
        assert_eq!(record.connected_at, Some(1_000));
        assert_eq!(record.state, BunkerClientState::Live);

        restarter.revoke_client(client.to_hex(), None).unwrap();
        assert_eq!(stored_connected_at(&storage, &client), None);
        stop_and_wait(&restarter, &running);
    }

    /// Connects `client` to the bunker `handler` runs on `secret`, asking for
    /// `get_public_key` alone.
    fn connect_for_key(
        mobile: &KeepMobile,
        handler: &BunkerHandler,
        client: PublicKey,
        secret: &str,
    ) -> keep_nip46::error::Result<keep_nip46::types::ConnectAuthorization> {
        let engine = handler.live_handler(&group()).expect("bunker running");
        mobile.runtime.block_on(engine.handle_connect(
            client,
            None,
            Some(secret.into()),
            Some("get_public_key".into()),
        ))
    }

    fn stored_grant(
        storage: &Arc<dyn SecureStorage>,
        client: &PublicKey,
    ) -> Option<keep_core::relay::StoredBunkerPermission> {
        relay_record(storage, Some(&group()))?
            .bunker_permissions
            .into_iter()
            .find(|g| g.pubkey_hex == client.to_hex())
    }

    // A client admitted on the secret is paired: its grant is stored, a
    // restart restores it with the same permissions and duration, it
    // reconnects on the spent secret without being asked, and a revoke drops
    // the stored grant.
    #[test]
    fn a_client_paired_on_the_secret_survives_a_restart_until_a_revoke() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let client = nostr_sdk::Keys::generate().public_key();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &url, None, &prompts);
        assert_eq!(
            connect_for_key(&mobile, &starter, client, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        save_listed(&mobile, &[client]);
        let paired = stored_grant(&storage, &client).expect("the grant is stored");
        assert!(paired.paired);
        let held = |handler: &BunkerHandler| {
            let engine = handler.live_handler(&group()).expect("bunker running");
            mobile
                .runtime
                .block_on(engine.list_clients())
                .into_iter()
                .find(|app| app.pubkey == client)
        };
        let before = held(&starter).unwrap();
        assert!(before.permissions.contains(Permission::GET_PUBLIC_KEY));
        assert!(!before.permissions.contains(Permission::SIGN_EVENT));
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &url, None, &prompts);
        let restored = held(&restarter).expect("restored at start");
        assert_eq!(restored.permissions, before.permissions);
        assert_eq!(restored.duration, before.duration);
        assert_eq!(
            connect_for_key(&mobile, &restarter, client, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::Readmitted
        );
        assert_eq!(held(&restarter).unwrap().permissions, before.permissions);
        assert_eq!(prompts.load(Ordering::Acquire), 0);

        restarter.revoke_client(client.to_hex(), None).unwrap();
        assert!(stored_grant(&storage, &client).is_none());
        stop_and_wait(&restarter, &running);
    }

    // A client paired on the secret for `get_public_key` alone, whose grant
    // a fallback rotation (another client's revoke that could not be
    // recorded) leaves scoped to the old transport key, is not restored
    // after a restart and cannot reconnect on the spent secret.
    #[test]
    fn a_fallback_rotation_and_a_restart_leave_no_client_to_readmit() {
        let (mem, _storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let [a, b] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &url, None, &prompts);
        connect_for_key(&mobile, &starter, a, &secret).unwrap();
        save_listed(&mobile, &[a, b]);
        let transport = |mobile: &KeepMobile| {
            with_bunker_config(mobile, &group(), |stored| {
                Ok(stored.transport_secret.clone())
            })
            .unwrap()
        };
        let before = transport(&mobile);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::BUNKER_REVOKE_PENDING_KEY.into());
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 1));
        assert!(starter.revoke_client(b.to_hex(), None).is_err());
        *mem.fail_writes_to.lock().unwrap() = None;
        assert_ne!(transport(&mobile), before, "the fallback rotated the keys");
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &url, None, &prompts);
        assert!(matches!(
            connect_for_key(&mobile, &restarter, a, &secret),
            Err(keep_core::error::KeepError::PermissionDenied(msg)) if msg == "invalid secret"
        ));
        let engine = restarter.live_handler(&group()).unwrap();
        assert!(mobile.runtime.block_on(engine.list_clients()).is_empty());
        stop_and_wait(&restarter, &running);
    }

    // A transport key a start has to replace leaves the stored grants scoped
    // to the old one, so none is restored and a client reconnecting on the
    // spent secret is refused.
    #[test]
    fn a_repaired_transport_key_leaves_no_client_to_readmit() {
        let (_mem, _storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let client = nostr_sdk::Keys::generate().public_key();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &url, None, &prompts);
        connect_for_key(&mobile, &starter, client, &secret).unwrap();
        save_listed(&mobile, &[client]);
        stop_and_wait(&starter, &running);
        with_bunker_config(&mobile, &group(), |stored| {
            stored.transport_secret = Some("00".repeat(32));
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &url, None, &prompts);
        let repaired = with_bunker_config(&mobile, &group(), |stored| {
            Ok(stored.transport_secret.clone())
        })
        .unwrap();
        assert_ne!(
            repaired,
            Some("00".repeat(32)),
            "the start replaced the key"
        );
        assert!(matches!(
            connect_for_key(&mobile, &restarter, client, &secret),
            Err(keep_core::error::KeepError::PermissionDenied(msg)) if msg == "invalid secret"
        ));
        let engine = restarter.live_handler(&group()).unwrap();
        assert!(mobile.runtime.block_on(engine.list_clients()).is_empty());
        stop_and_wait(&restarter, &running);
    }

    // A nostrconnect client's record carries the relays it picked, and a
    // bunker:// client's none, since it is reached over the bunker's own.
    #[test]
    fn a_clients_record_says_which_relays_reach_it() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let scanned = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(
                nostrconnect_uri(&scanned, &[&client_url], "sign_event:1"),
                None,
                None,
            )
            .unwrap();
        let pasted = nostr_sdk::Keys::generate().public_key();
        let registered = nostr_sdk::Keys::generate().public_key();
        let engine = starter.live_handler(&group()).expect("bunker running");
        mobile
            .runtime
            .block_on(engine.register_nostrconnect_client(
                registered,
                "Registered App".into(),
                None,
                None,
            ))
            .unwrap();
        save_listed(&mobile, &[scanned, pasted, registered]);

        let records = starter.list_bunker_clients(None).unwrap();
        let mut sorted: Vec<String> = records.iter().map(|r| r.pubkey.clone()).collect();
        sorted.sort();
        assert_eq!(
            records.iter().map(|r| r.pubkey.clone()).collect::<Vec<_>>(),
            sorted
        );
        assert_eq!(records.len(), 3);
        assert_eq!(
            record_of(&starter, &registered).name,
            fallback_client_name(&registered),
            "a save names a new client by its key, whatever the engine calls it"
        );

        let scanned_record = record_of(&starter, &scanned);
        let joined = stored_config(&storage)
            .nostrconnect_relays
            .get(&scanned.to_hex())
            .cloned()
            .unwrap();
        assert!(!joined.is_empty());
        assert_eq!(scanned_record.relays, joined);
        assert!(!scanned_record.uses_bunker_relays);
        assert_eq!(scanned_record.name, "Scanned App");
        assert_eq!(
            scanned_record.methods,
            vec!["get_public_key".to_string(), "sign_event".to_string()]
        );
        assert!(scanned_record.last_used_at.is_some());
        assert_eq!(scanned_record.state, BunkerClientState::Live);

        let pasted_record = record_of(&starter, &pasted);
        assert!(pasted_record.relays.is_empty());
        assert!(pasted_record.uses_bunker_relays);
        assert_eq!(pasted_record.name, fallback_client_name(&pasted));
        assert!(pasted_record.connected_at.is_some());
        assert!(pasted_record.last_used_at.is_none());
        assert_eq!(pasted_record.state, BunkerClientState::ListedNotLive);
        stop_and_wait(&starter, &running);
    }

    // A stored name is shown without bidi or zero-width characters and
    // bounded, however it was written.
    #[test]
    fn a_clients_name_is_sanitized_when_read() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let raw = format!("\u{202E}evil\u{200B}{}", "x".repeat(100));
        with_bunker_config(&mobile, &group(), |stored| {
            stored
                .client_metadata
                .get_mut(&client.to_hex())
                .unwrap()
                .name = raw.clone();
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();

        let name = record_of(&handler, &client).name;
        assert!(!name.contains('\u{202E}') && !name.contains('\u{200B}'));
        assert!(name.starts_with("evilxxx"));
        assert_eq!(name.chars().count(), 64 + "...".len());
    }

    // Live while the bunker serves the client, listed but not live once it
    // stops, and unauthorized once revoked or never listed.
    #[test]
    fn a_clients_state_follows_the_bunker_and_the_list() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .unwrap();
        let npub = nostr_sdk::ToBech32::to_bech32(&client).unwrap();

        assert_eq!(
            starter.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::Live
        );
        assert_eq!(
            starter.bunker_client_state(npub.clone(), None).unwrap(),
            BunkerClientState::Live
        );
        // Held, as a rejoin holds it, so a stopped engine still has clients.
        let _engine = starter.live_handler(&group()).expect("bunker running");
        stop_and_wait(&starter, &running);
        assert_eq!(
            starter.bunker_client_state(npub, None).unwrap(),
            BunkerClientState::ListedNotLive
        );
        assert_eq!(
            record_of(&starter, &client).state,
            BunkerClientState::ListedNotLive
        );

        starter.revoke_client(client.to_hex(), None).unwrap();
        assert_eq!(
            starter.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::Unauthorized
        );
        assert!(starter.list_bunker_clients(None).unwrap().is_empty());
        assert_eq!(
            starter
                .bunker_client_state(nostr_sdk::Keys::generate().public_key().to_hex(), None)
                .unwrap(),
            BunkerClientState::Unauthorized
        );
        assert!(matches!(
            starter.bunker_client_state("not a key".into(), None),
            Err(KeepMobileError::InvalidInput { .. })
        ));
    }

    // A listing an accept left unsettled counts while that accept owns it,
    // and not once nothing does, as after a restart.
    #[test]
    fn an_unsettled_listing_no_accept_owns_is_unauthorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        assert_eq!(
            handler.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::ListedNotLive
        );

        let restarted = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let restarter = BunkerHandler::new(Arc::clone(&restarted));
        assert_eq!(
            restarter
                .bunker_client_state(client.to_hex(), None)
                .unwrap(),
            BunkerClientState::Unauthorized
        );
        assert_eq!(
            record_of(&restarter, &client).state,
            BunkerClientState::Unauthorized
        );

        {
            let _start_guard = restarted.bunker_start_lock.lock().unwrap();
            restarter.finish_unsettled(&group(), None).unwrap();
        }
        assert!(!stored_config(&storage)
            .client_metadata
            .contains_key(&client.to_hex()));
    }

    // A config written before client metadata existed still loads, and its
    // clients have no connected_at rather than an invented one. One that
    // cannot be read is an error, never an answer.
    #[test]
    fn a_config_from_before_client_metadata_loads() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        mem.data.lock().unwrap().insert(
            bunker_key(),
            format!(
                r#"{{"enabled":true,"authorized_clients":["{}"]}}"#,
                client.to_hex()
            )
            .into_bytes(),
        );

        let records = handler.list_bunker_clients(None).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].connected_at, None);
        assert_eq!(records[0].name, fallback_client_name(&client));
        assert_eq!(records[0].state, BunkerClientState::ListedNotLive);
        save_listed(&mobile, &[client]);
        assert_eq!(stored_connected_at(&storage, &client), None);

        mem.data
            .lock()
            .unwrap()
            .insert(bunker_key(), b"not json".to_vec());
        assert!(matches!(
            handler.bunker_client_state(client.to_hex(), None),
            Err(KeepMobileError::StorageError { .. })
        ));
        assert!(handler.list_bunker_clients(None).is_err());
    }

    // Every way a client is unlisted drops its metadata from storage.
    #[test]
    fn unlisting_a_client_drops_its_metadata() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let [a, b, c] = [(); 3].map(|()| nostr_sdk::Keys::generate().public_key());
        save_listed(&mobile, &[a, b, c]);
        assert_eq!(stored_config(&storage).client_metadata.len(), 3);

        handler.revoke_client(a.to_hex(), None).unwrap();
        let stored = stored_config(&storage);
        assert!(!stored.client_metadata.contains_key(&a.to_hex()));
        assert!(stored.client_metadata.contains_key(&b.to_hex()));

        save_listed(&mobile, &[c]);
        let stored = stored_config(&storage);
        assert!(!stored.client_metadata.contains_key(&b.to_hex()));
        assert!(stored.client_metadata.contains_key(&c.to_hex()));

        handler.revoke_all_clients(None).unwrap();
        assert!(stored_config(&storage).client_metadata.is_empty());
    }

    // Any handler on the same KeepMobile sees the bunker another one
    // started as live while it serves, and not once it stops, even with its
    // engine still held.
    #[test]
    fn a_fresh_handler_sees_the_same_live_clients() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        starter
            .accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None)
            .unwrap();

        let fresh = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            fresh.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::Live
        );
        assert_eq!(record_of(&fresh, &client).state, BunkerClientState::Live);

        let _engine = starter.live_handler(&group()).expect("bunker running");
        stop_and_wait(&starter, &running);
        assert_eq!(
            fresh.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::ListedNotLive
        );
        assert_eq!(
            BunkerHandler::new(Arc::clone(&mobile))
                .bunker_client_state(client.to_hex(), None)
                .unwrap(),
            BunkerClientState::ListedNotLive
        );
    }

    // The prompt for a nostrconnect request names what an accept grants from
    // BUNKER_CONNECT_GRANT, which holds only while the live server's connect
    // grant is that same constant.
    #[test]
    fn the_servers_connect_grant_is_the_one_prompts_name() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(storage).unwrap();
        let config = bunker_server_config(&mobile, "secret", Vec::new()).unwrap();
        assert_eq!(config.connect_grant, BUNKER_CONNECT_GRANT);
    }

    /// Publishes `engine` through `handler` as a serving bunker, without a
    /// server behind it, and returns its serving flag.
    fn publish_engine(
        mobile: &KeepMobile,
        handler: &BunkerHandler,
        engine: &Arc<SignerHandler>,
    ) -> Arc<AtomicBool> {
        let serving = Arc::new(AtomicBool::new(true));
        assert!(handler
            .publish_server(
                String::new(),
                engine,
                Arc::clone(&serving),
                *mobile.live_generation.borrow(),
                &group(),
                tokio::sync::oneshot::channel().0,
                None,
                ""
            )
            .is_ok());
        serving
    }

    fn state_of(handler: &BunkerHandler, client: &PublicKey) -> BunkerClientState {
        handler.bunker_client_state(client.to_hex(), None).unwrap()
    }

    // A client the serving engine admitted that the app never listed, as
    // after a connect whose save failed, is unauthorized, and is returned
    // as such so the app can see it.
    #[test]
    fn an_engine_only_client_is_unauthorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, _) = engine_knowing(&client);
        let _serving = publish_engine(&mobile, &handler, &engine);

        assert_eq!(state_of(&handler, &client), BunkerClientState::Unauthorized);
        let record = record_of(&handler, &client);
        assert_eq!(record.state, BunkerClientState::Unauthorized);
        assert_eq!(record.last_used_at, None);
    }

    // While a revoke of every client is pending a start restores none of
    // them, so none reads as authorized.
    #[test]
    fn a_pending_revoke_of_every_client_leaves_none_authorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, _) = engine_knowing(&client);
        let _serving = publish_engine(&mobile, &handler, &engine);
        save_listed(&mobile, &[client]);
        assert_eq!(state_of(&handler, &client), BunkerClientState::Live);

        with_bunker_config(&mobile, &group(), |stored| {
            stored.pending_revoke_all = true;
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();
        assert_eq!(state_of(&handler, &client), BunkerClientState::Unauthorized);
        assert_eq!(
            record_of(&handler, &client).state,
            BunkerClientState::Unauthorized
        );
    }

    // A listed client whose single revoke is still pending is unauthorized,
    // even while the engine holds it.
    #[test]
    fn a_listed_client_with_a_pending_revoke_is_unauthorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, _) = engine_knowing(&client);
        let _serving = publish_engine(&mobile, &handler, &engine);
        save_listed(&mobile, &[client]);
        with_bunker_config(&mobile, &group(), |stored| {
            stored.pending_revokes.push(client.to_hex());
            persist_bunker_config(&mobile.storage, &bunker_key(), stored)
        })
        .unwrap();
        assert!(is_listed(&storage, &client));
        assert_eq!(state_of(&handler, &client), BunkerClientState::Unauthorized);
    }

    // A listing whose accept failed and is rolling back is not restored by
    // a start, so it does not count while it waits.
    #[test]
    fn a_listing_rolling_back_is_unauthorized() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        handler
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        assert_eq!(
            state_of(&handler, &client),
            BunkerClientState::ListedNotLive
        );

        handler
            .nostrconnect_listings()
            .get_mut(&(group(), client))
            .unwrap()
            .state = ListingState::RollingBack;
        assert_eq!(state_of(&handler, &client), BunkerClientState::Unauthorized);
    }

    // A grant that expired in the serving engine is not live: a listed
    // client reads as listed, with no last use, and an unlisted one as
    // unauthorized.
    #[test]
    fn an_expired_grant_is_not_live() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let [listed, unlisted] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        let (engine, permissions) = engine_knowing(&listed);
        {
            let mut pm = mobile.runtime.block_on(permissions.lock());
            assert!(pm.connect(unlisted, "other".into()));
            for client in [listed, unlisted] {
                pm.set_duration(&client, keep_nip46::PermissionDuration::Seconds(0));
            }
        }
        let _serving = publish_engine(&mobile, &handler, &engine);
        save_listed(&mobile, &[listed]);
        std::thread::sleep(Duration::from_millis(1_100));

        let record = record_of(&handler, &listed);
        assert_eq!(record.state, BunkerClientState::ListedNotLive);
        assert_eq!(record.last_used_at, None);
        assert_eq!(
            state_of(&handler, &unlisted),
            BunkerClientState::Unauthorized
        );
    }

    // A teardown moves the generation before the server's task clears its
    // serving flag, and from then on its clients are not live.
    #[test]
    fn a_generation_bump_ends_live_before_the_flag_clears() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, _) = engine_knowing(&client);
        let serving = publish_engine(&mobile, &handler, &engine);
        save_listed(&mobile, &[client]);
        assert_eq!(state_of(&handler, &client), BunkerClientState::Live);

        mobile.invalidate_live_node();
        assert!(serving.load(Ordering::Acquire));
        assert_eq!(
            state_of(&handler, &client),
            BunkerClientState::ListedNotLive
        );
    }
    const GROUP_B: [u8; 32] = [9; 32];

    fn group_b() -> String {
        hex::encode(GROUP_B)
    }

    /// Stores a share record under `group` and makes it the active account,
    /// as the platform does.
    fn switch_to(mem: &MemStorage, mobile: &KeepMobile, group: &str) {
        let mut held = mem.held();
        if !held.iter().any(|g| g == group) {
            held.push(group.to_owned());
        }
        *mem.held.lock().unwrap() = Some(held);
        mem.data
            .lock()
            .unwrap()
            .entry(group.to_owned())
            .or_insert_with(|| b"share".to_vec());
        mobile.set_active_share(group.to_owned()).unwrap();
    }

    fn config_of(storage: &Arc<dyn SecureStorage>, group: &str) -> Option<StoredBunkerConfig> {
        load_bunker_config(storage, &crate::bunker_config_key(group)).unwrap()
    }

    fn relay_record(
        storage: &Arc<dyn SecureStorage>,
        group: Option<&str>,
    ) -> Option<crate::persistence::StoredRelayConfig> {
        crate::persistence::load_relay_config(storage, &crate::relay_config_key(group)).unwrap()
    }

    fn grants_of(storage: &Arc<dyn SecureStorage>, group: Option<&str>) -> Vec<String> {
        relay_record(storage, group)
            .map(|r| {
                r.bunker_permissions
                    .into_iter()
                    .map(|g| g.pubkey_hex)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn mem_mobile() -> (Arc<MemStorage>, Arc<dyn SecureStorage>, Arc<KeepMobile>) {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        (mem, storage, mobile)
    }

    // Switching to another account and back keeps everything the first
    // account's bunker had: its clients, keys, metadata and grants.
    #[test]
    fn an_account_keeps_its_bunker_state_across_a_switch_and_back() {
        let (mem, storage, mobile) = mem_mobile();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        persist_grants(&mobile, &[client]);
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let before = config_of(&storage, &group()).unwrap();
        assert!(before.client_metadata.contains_key(&client.to_hex()));

        switch_to(&mem, &mobile, &group_b());
        let other = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[other]);
        handler.rotate_bunker_credentials(None).unwrap();
        handler.revoke_all_clients(None).unwrap();
        let (b_transport, _) = load_or_create_bunker_keys(&mobile, &group_b()).unwrap();
        assert_ne!(*b_transport, *transport, "each account has its own key");

        switch_to(&mem, &mobile, &group());
        assert_eq!(
            mobile.get_bunker_config().unwrap().authorized_clients,
            vec![client.to_hex()]
        );
        let after = config_of(&storage, &group()).unwrap();
        assert_eq!(after.authorized_clients, before.authorized_clients);
        assert_eq!(after.transport_secret, before.transport_secret);
        assert_eq!(after.connect_secret, before.connect_secret);
        assert_eq!(after.client_metadata, before.client_metadata);
        let (again, secret_again) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_eq!(*again, *transport);
        assert_eq!(*secret_again, *secret);
        assert_eq!(restored_clients(&mobile), vec![client.to_hex()]);
    }

    // Another account starts with no clients, and what it saves stays its
    // own.
    #[test]
    fn another_accounts_bunker_starts_empty_and_saves_apart() {
        let (mem, storage, mobile) = mem_mobile();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let a = mobile.get_bunker_config().unwrap();

        switch_to(&mem, &mobile, &group_b());
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert!(handler.list_bunker_clients(None).unwrap().is_empty());
        let other = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[other]);
        assert_eq!(
            handler
                .list_bunker_clients(None)
                .unwrap()
                .into_iter()
                .map(|r| r.pubkey)
                .collect::<Vec<_>>(),
            vec![other.to_hex()]
        );
        assert_eq!(
            handler.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::Unauthorized
        );
        assert_eq!(
            config_of(&storage, &group()).unwrap().authorized_clients,
            vec![client.to_hex()]
        );

        switch_to(&mem, &mobile, &group());
        let again = mobile.get_bunker_config().unwrap();
        assert_eq!(again.authorized_clients, a.authorized_clients);
        assert_eq!(again.revision, a.revision);
    }

    // The kill switch is the device's, not the account's.
    #[test]
    fn the_kill_switch_stays_global_across_a_switch() {
        let (mem, _storage, mobile) = mem_mobile();
        mobile.set_kill_switch(true).unwrap();
        switch_to(&mem, &mobile, &group_b());
        assert!(mobile.get_kill_switch().unwrap());
        mobile.set_kill_switch(false).unwrap();
        switch_to(&mem, &mobile, &group());
        assert!(!mobile.get_kill_switch().unwrap());
    }

    /// Writes a bunker config and grants as a build from before per-account
    /// state left them, the grants tagged for `scope_group` when given.
    fn write_legacy(
        storage: &Arc<dyn SecureStorage>,
        client: &PublicKey,
        scope_group: Option<[u8; 32]>,
    ) -> StoredBunkerConfig {
        let transport = [5u8; 32];
        let mut legacy = StoredBunkerConfig {
            enabled: true,
            authorized_clients: vec![client.to_hex()],
            client_list_revision: 4,
            transport_secret: Some(hex::encode(transport)),
            connect_secret: Some("c0ffee".into()),
            ..StoredBunkerConfig::default()
        };
        legacy.note_listed(client, || "legacy app".into());
        persist_bunker_config(storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
        let relays = crate::persistence::StoredRelayConfig {
            frost_relays: vec!["wss://kept.example.com".into()],
            bunker_permissions: vec![remembered(client)],
            bunker_permissions_scope: scope_group.map(|g| grant_scope(&transport, &g).unwrap()),
            ..Default::default()
        };
        crate::persistence::persist_relay_config(storage, &crate::relay_config_key(None), &relays)
            .unwrap();
        legacy
    }

    fn assert_global_cleared(storage: &Arc<dyn SecureStorage>) {
        assert!(
            load_bunker_config(storage, crate::BUNKER_CONFIG_STORAGE_KEY)
                .unwrap()
                .is_none()
        );
        let global = relay_record(storage, None).unwrap();
        assert!(global.bunker_permissions.is_empty());
        assert!(global.bunker_permissions_scope.is_none());
        assert_eq!(
            global.frost_relays,
            vec!["wss://kept.example.com".to_string()]
        );
    }

    fn assert_inherited(
        storage: &Arc<dyn SecureStorage>,
        group: &str,
        legacy: &StoredBunkerConfig,
        client: &PublicKey,
    ) {
        let moved = config_of(storage, group).expect("the account inherited the config");
        assert_eq!(moved.authorized_clients, legacy.authorized_clients);
        assert_eq!(moved.transport_secret, legacy.transport_secret);
        assert_eq!(moved.connect_secret, legacy.connect_secret);
        assert_eq!(moved.client_metadata, legacy.client_metadata);
        assert_eq!(moved.client_list_revision, legacy.client_list_revision);
        assert!(moved.migrated_to.is_none());
        assert_eq!(grants_of(storage, Some(group)), vec![client.to_hex()]);
    }

    // The group the grants were made for inherits the old config and
    // grants, even with another account active.
    #[test]
    fn the_migration_gives_the_old_bunker_to_the_scopes_group() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, Some(GROUP_B));
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert_inherited(&storage, &group_b(), &legacy, &client);
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert_global_cleared(&storage);
        let scope = grant_scope(&[5u8; 32], &GROUP_B).unwrap();
        assert_eq!(
            mobile
                .load_bunker_permissions(&group_b(), &scope)
                .into_iter()
                .map(|g| g.pubkey_hex)
                .collect::<Vec<_>>(),
            vec![client.to_hex()]
        );
    }

    // With no scope to go by, the active account inherits.
    #[test]
    fn the_migration_gives_an_unscoped_bunker_to_the_active_account() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, None);
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert_eq!(
            mobile.get_bunker_config().unwrap().authorized_clients,
            vec![client.to_hex()]
        );
        assert_inherited(&storage, &group(), &legacy, &client);
        assert_global_cleared(&storage);
    }

    // With neither a scope nor an active account nothing moves, and a
    // later access with an account selected moves it there.
    #[test]
    fn the_migration_waits_for_an_account_and_then_moves() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, None);
        mem.set_active_share_key(None).unwrap();
        mem.hold(&[&group(), &group_b()]);
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let untouched = mem.data.lock().unwrap().clone();

        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert!(
            BunkerHandler::new(Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap()))
                .list_bunker_clients(None)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            with_bunker_config(&mobile, &group(), |_| Ok(())),
            Err(KeepMobileError::StorageError { .. })
        ));
        mem.pointer_unreadable.store(true, Ordering::Release);
        assert!(matches!(
            with_bunker_config(&mobile, &group(), |_| Ok(())),
            Err(KeepMobileError::StorageError { .. })
        ));
        mem.pointer_unreadable.store(false, Ordering::Release);
        assert_eq!(*mem.data.lock().unwrap(), untouched, "nothing moved");

        mem.set_active_share_key(Some(group())).unwrap();
        assert_eq!(
            mobile.get_bunker_config().unwrap().authorized_clients,
            vec![client.to_hex()]
        );
        assert_inherited(&storage, &group(), &legacy, &client);
        assert_global_cleared(&storage);
    }

    // A migration stopped after any step finishes on the next access, for
    // the group it recorded, whatever account is active by then, and a run
    // over a finished one changes nothing.
    #[test]
    fn a_migration_stopped_part_way_finishes_for_the_group_it_chose() {
        let client = nostr_sdk::Keys::generate().public_key();
        let crashed = |steps: usize| {
            let mem = Arc::new(MemStorage::default());
            mem.hold(&[&group(), &group_b()]);
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let mut legacy = write_legacy(&storage, &client, None);
            legacy.migrated_to = Some(group());
            persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
            if steps >= 2 {
                let mut moved: StoredBunkerConfig =
                    serde_json::from_slice(&serde_json::to_vec(&legacy).unwrap()).unwrap();
                moved.migrated_to = None;
                persist_bunker_config(&storage, &bunker_key(), &moved).unwrap();
                let global = relay_record(&storage, None).unwrap();
                crate::persistence::persist_relay_config(
                    &storage,
                    &crate::relay_config_key(Some(&group())),
                    &crate::persistence::StoredRelayConfig {
                        bunker_permissions: global.bunker_permissions.clone(),
                        bunker_permissions_scope: global.bunker_permissions_scope.clone(),
                        ..Default::default()
                    },
                )
                .unwrap();
            }
            if steps >= 3 {
                storage
                    .delete_share_by_key(crate::BUNKER_CONFIG_STORAGE_KEY.into())
                    .unwrap();
            }
            legacy.migrated_to = None;
            (mem, storage, legacy)
        };

        for steps in 1..=3 {
            let (mem, storage, legacy) = crashed(steps);
            mem.set_active_share_key(Some(group_b())).unwrap();
            let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
            assert!(
                mobile
                    .get_bunker_config()
                    .unwrap()
                    .authorized_clients
                    .is_empty(),
                "after step {steps} the active account inherited nothing"
            );
            assert!(config_of(&storage, &group_b()).is_none(), "step {steps}");
            assert!(
                grants_of(&storage, Some(&group_b())).is_empty(),
                "step {steps}"
            );
            assert_inherited(&storage, &group(), &legacy, &client);
            assert_global_cleared(&storage);

            let settled = mem.data.lock().unwrap().clone();
            for _ in 0..2 {
                let again = KeepMobile::new(Arc::clone(&storage)).unwrap();
                again.get_bunker_config().unwrap();
                with_bunker_config(&again, &group(), |_| Ok(())).unwrap();
            }
            assert_eq!(*mem.data.lock().unwrap(), settled, "step {steps} ran twice");
        }
    }

    // With no account selected the bunker reads as empty and nothing can be
    // written, and a pointer that cannot be read is an error.
    #[test]
    fn with_no_active_account_the_bunker_reads_empty_and_refuses_writes() {
        let (mem, storage, mobile) = mem_mobile();
        mem.set_active_share_key(None).unwrap();
        mem.hold(&[&group(), &group_b()]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let empty = mobile.get_bunker_config().unwrap();
        assert!(!empty.enabled);
        assert!(empty.authorized_clients.is_empty());
        assert!(handler.list_bunker_clients(None).unwrap().is_empty());
        assert_eq!(
            handler.bunker_client_state(client.to_hex(), None).unwrap(),
            BunkerClientState::Unauthorized
        );
        assert!(
            !handler
                .parse_nostrconnect(nostrconnect_uri(&client, &["wss://relay.example.com"], ""))
                .unwrap()
                .already_connected
        );
        let no_account = |result: Result<(), KeepMobileError>| {
            assert!(
                matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "No active share set"),
                "{result:?}"
            )
        };
        no_account(mobile.save_bunker_config(crate::BunkerConfigInfo {
            enabled: true,
            authorized_clients: vec![client.to_hex()],
            revision: None,
            account: None,
        }));
        no_account(handler.revoke_client(client.to_hex(), None));
        no_account(handler.revoke_all_clients(None));
        no_account(handler.rotate_bunker_credentials(None));
        assert!(mem
            .data
            .lock()
            .unwrap()
            .keys()
            .all(|k| !k.starts_with("__keep_bunker")));
        drop(storage);

        mem.pointer_unreadable.store(true, Ordering::Release);
        assert!(matches!(
            mobile.get_bunker_config(),
            Err(KeepMobileError::StorageError { .. })
        ));
        assert!(matches!(
            handler.list_bunker_clients(None),
            Err(KeepMobileError::StorageError { .. })
        ));
    }

    // A switch stops the old account's bunker and clears none of its state.
    #[test]
    fn a_switch_moves_the_generation_and_clears_nothing() {
        let (mem, _storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        persist_remembered(&mobile, &[client]);
        let before = mem.data.lock().unwrap().clone();
        let generation = *mobile.live_generation.borrow();

        switch_to(&mem, &mobile, &group_b());
        assert_ne!(*mobile.live_generation.borrow(), generation);
        let mut after = mem.data.lock().unwrap().clone();
        after.remove(&group_b());
        assert_eq!(after, before);
    }

    // A record written before per-account state loads, and moves.
    #[test]
    fn a_legacy_record_still_loads() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        mem.data.lock().unwrap().insert(
            crate::BUNKER_CONFIG_STORAGE_KEY.into(),
            format!(
                r#"{{"enabled":true,"authorized_clients":["{}"]}}"#,
                client.to_hex()
            )
            .into_bytes(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let config = mobile.get_bunker_config().unwrap();
        assert!(config.enabled);
        assert_eq!(config.authorized_clients, vec![client.to_hex()]);
        assert!(config_of(&storage, &group()).unwrap().migrated_to.is_none());
    }

    // An accept still in flight when the account switches fails, writes
    // nothing for the new account, and leaves its client marked unsettled
    // for the old account's next start, which rolls it back.
    #[test]
    fn an_accept_in_flight_across_a_switch_stays_with_its_account() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let switching = Arc::downgrade(&mobile);
        let switcher = Arc::clone(&mem);
        let switched = Arc::new(AtomicBool::new(false));
        let switched_once = Arc::clone(&switched);
        let (_client_relay, client_url, _) = policy_relay(&mobile, move |_| {
            if let Some(mobile) = switching.upgrade() {
                if !switched_once.swap(true, Ordering::AcqRel) {
                    // Unreadable, so the rollback cannot drop the client's
                    // grants and keeps its mark.
                    switcher.data.lock().unwrap().insert(
                        crate::relay_config_key(Some(&group())),
                        b"not json".to_vec(),
                    );
                    // Off the relay's runtime, since the teardown blocks on
                    // one.
                    let switcher = Arc::clone(&switcher);
                    std::thread::spawn(move || switch_to(&switcher, &mobile, &group_b()))
                        .join()
                        .unwrap();
                }
            }
            Some(true)
        });
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();

        let result =
            starter.accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None);
        assert!(switched.load(Ordering::Acquire), "the switch never ran");
        assert!(
            matches!(result, Err(KeepMobileError::BunkerNotRunning)),
            "{result:?}"
        );
        mem.data
            .lock()
            .unwrap()
            .remove(&crate::relay_config_key(Some(&group())));
        assert!(config_of(&storage, &group_b()).is_none());
        assert!(relay_record(&storage, Some(&group_b())).is_none());
        let a = config_of(&storage, &group()).unwrap();
        assert!(a.unsettled_nostrconnect.contains(&client.to_hex()));
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        stop_and_wait(&starter, &running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let _start_guard = restarter.start_guard();
        let restored = restarter
            .grants_to_restore(&group(), &test_scope(&mobile))
            .unwrap();
        assert!(restored.iter().all(|g| g.pubkey != client));
        let a = config_of(&storage, &group()).unwrap();
        assert!(!a.unsettled_nostrconnect.contains(&client.to_hex()));
        assert!(!a.authorized_clients.contains(&client.to_hex()));
        assert!(!grants_of(&storage, Some(&group())).contains(&client.to_hex()));
        assert!(config_of(&storage, &group_b()).is_none());
    }
    // With no pointer stored and one share held, the old record goes to
    // that share, as its node is built on it, whether the platform infers
    // the share or only the registry names it, and the bunker works.
    #[test]
    fn the_migration_gives_the_old_bunker_to_the_only_share_with_no_pointer() {
        for infer in [true, false] {
            let mem = Arc::new(MemStorage::default());
            let storage: Arc<dyn SecureStorage> = mem.clone();
            mem.set_active_share_key(None).unwrap();
            mem.infer_single.store(infer, Ordering::Release);
            let client = nostr_sdk::Keys::generate().public_key();
            let legacy = write_legacy(&storage, &client, None);
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());

            let read = mobile.get_bunker_config().unwrap();
            assert_eq!(
                read.authorized_clients,
                vec![client.to_hex()],
                "infer {infer}"
            );
            assert_eq!(read.account, Some(group()));
            assert_inherited(&storage, &group(), &legacy, &client);
            assert_global_cleared(&storage);
            assert!(
                matches!(
                    mem.read_active_share_key(),
                    crate::signing_policy::StorageRead::Absent
                ),
                "nothing wrote the pointer"
            );
            let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
            assert_eq!(*transport, [5u8; 32]);
            let other = nostr_sdk::Keys::generate().public_key();
            save_listed(&mobile, &[client, other]);
            assert_eq!(
                BunkerHandler::new(Arc::clone(&mobile))
                    .list_bunker_clients(None)
                    .unwrap()
                    .len(),
                2
            );
        }
    }

    // An unreadable global relay config holds the old record back, since
    // its scope may name another account, unless the account is already
    // recorded. The discard is the way out when it never reads.
    #[test]
    fn an_unreadable_global_relay_config_waits_unless_the_account_is_recorded() {
        for recorded in [false, true] {
            let mem = Arc::new(MemStorage::default());
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let client = nostr_sdk::Keys::generate().public_key();
            let mut legacy = write_legacy(&storage, &client, None);
            if recorded {
                legacy.migrated_to = Some(group());
                persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
                legacy.migrated_to = None;
            }
            mem.data
                .lock()
                .unwrap()
                .insert(crate::relay_config_key(None), b"not json".to_vec());
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());

            if recorded {
                assert_eq!(
                    mobile.get_bunker_config().unwrap().authorized_clients,
                    vec![client.to_hex()]
                );
                let moved = config_of(&storage, &group()).unwrap();
                assert_eq!(moved.transport_secret, legacy.transport_secret);
                assert!(old_record_bytes(&mem).is_none());
                continue;
            }
            assert!(matches!(
                mobile.get_bunker_config(),
                Err(KeepMobileError::BunkerLegacyRecordUnreadable)
            ));
            assert!(old_record_bytes(&mem).is_some());
            assert!(config_of(&storage, &group()).is_none());

            BunkerHandler::new(Arc::clone(&mobile))
                .discard_unreadable_bunker_record(None, None)
                .unwrap();
            assert!(old_record_bytes(&mem).is_none());
            assert!(mobile
                .get_bunker_config()
                .unwrap()
                .authorized_clients
                .is_empty());
            assert_eq!(
                mem.data.lock().unwrap().get(&crate::relay_config_key(None)),
                Some(&b"not json".to_vec()),
                "the global relay config is left in place"
            );
        }
    }

    fn holds_secret(mem: &MemStorage, secret: &str) -> bool {
        mem.data
            .lock()
            .unwrap()
            .values()
            .any(|v| String::from_utf8_lossy(v).contains(secret))
    }

    // State made for an account no longer held is given to no other: a
    // scope naming such an account, or with no scope a pointer naming one,
    // deletes it, and the account left starts fresh under a key of its own.
    #[test]
    fn the_old_bunker_of_an_account_not_held_goes_to_no_one() {
        let legacy_transport = hex::encode([5u8; 32]);
        for (by_scope, infer) in [(true, false), (false, false), (false, true)] {
            let mem = Arc::new(MemStorage::default());
            mem.infer_single.store(infer, Ordering::Release);
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let client = nostr_sdk::Keys::generate().public_key();
            write_legacy(&storage, &client, by_scope.then_some(GROUP_B));
            if !by_scope {
                mem.set_active_share_key(Some(group_b())).unwrap();
            }
            assert!(holds_secret(&mem, &legacy_transport));
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());

            with_bunker_config(&mobile, &group(), |_| Ok(())).unwrap();
            assert!(config_of(&storage, &group()).is_none(), "scope {by_scope}");
            assert!(
                config_of(&storage, &group_b()).is_none(),
                "scope {by_scope}"
            );
            assert!(grants_of(&storage, Some(&group())).is_empty());
            assert!(grants_of(&storage, Some(&group_b())).is_empty());
            assert_global_cleared(&storage);
            assert!(!holds_secret(&mem, &legacy_transport), "scope {by_scope}");

            mem.set_active_share_key(Some(group())).unwrap();
            assert!(mobile
                .get_bunker_config()
                .unwrap()
                .authorized_clients
                .is_empty());
            let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
            assert_ne!(*transport, [5u8; 32]);
            assert_ne!(secret.as_str(), "c0ffee");
        }
    }

    // A scope without a group after its transport key is no scope: the
    // active account inherits, not the group the text happens to spell.
    #[test]
    fn a_scope_with_no_group_suffix_counts_as_none() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, None);
        let mut relays = relay_record(&storage, None).unwrap();
        relays.bunker_permissions_scope = Some(group_b());
        crate::persistence::persist_relay_config(&storage, &crate::relay_config_key(None), &relays)
            .unwrap();
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        mobile.get_bunker_config().unwrap();
        assert_inherited(&storage, &group(), &legacy, &client);
        assert!(config_of(&storage, &group_b()).is_none());
    }

    // A save, revoke, revoke of all or rotation made for an account no
    // longer active is refused and changes nothing.
    #[test]
    fn a_write_for_another_account_is_refused_and_writes_nothing() {
        let (mem, _storage, mobile) = mem_mobile();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let read = mobile.get_bunker_config().unwrap();
        assert_eq!(read.account, Some(group()));
        switch_to(&mem, &mobile, &group_b());
        save_listed(&mobile, &[]);
        let before = mem.data.lock().unwrap().clone();
        let generation = *mobile.live_generation.borrow();

        let stale = |result: Result<(), KeepMobileError>| {
            assert!(
                matches!(result, Err(KeepMobileError::BunkerConfigChanged)),
                "{result:?}"
            )
        };
        stale(mobile.save_bunker_config(crate::BunkerConfigInfo {
            revision: None,
            ..read
        }));
        stale(handler.revoke_client(client.to_hex(), Some(group())));
        stale(handler.revoke_all_clients(Some(group())));
        stale(handler.rotate_bunker_credentials(Some(group().to_uppercase())));
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert_eq!(
            *mobile.live_generation.borrow(),
            generation,
            "nothing was stopped"
        );

        handler
            .revoke_client(client.to_hex(), Some(group_b().to_uppercase()))
            .unwrap();
        handler.rotate_bunker_credentials(None).unwrap();
    }

    // With the platform naming no account, the account is the one a node is
    // built on: the only share held, not a stale pointer.
    #[test]
    fn with_no_platform_answer_the_account_is_the_one_a_node_uses() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.get_none.store(true, Ordering::Release);
        mem.set_active_share_key(Some(group_b())).unwrap();
        assert_eq!(mobile.get_bunker_config().unwrap().account, Some(group()));
        assert_eq!(mobile.active_bunker_group().unwrap(), Some(group()));
        mem.hold(&[&group(), &"cd".repeat(32)]);
        assert_eq!(mobile.active_bunker_group().unwrap(), None);
    }

    fn old_record_bytes(mem: &MemStorage) -> Option<Vec<u8>> {
        mem.data
            .lock()
            .unwrap()
            .get(crate::BUNKER_CONFIG_STORAGE_KEY)
            .cloned()
    }

    // An old record that loads but does not parse never will: it is deleted
    // with the global grants, and no account is held back by it.
    #[test]
    fn a_corrupt_old_record_is_deleted_and_every_account_works() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, Some(GROUP));
        mem.data.lock().unwrap().insert(
            crate::BUNKER_CONFIG_STORAGE_KEY.into(),
            b"{\"transport_secret\": 5".to_vec(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert!(old_record_bytes(&mem).is_none());
        assert_global_cleared(&storage);
        assert!(grants_of(&storage, Some(&group())).is_empty());
        switch_to(&mem, &mobile, &group_b());
        save_listed(&mobile, &[client]);
        assert_eq!(
            mobile.get_bunker_config().unwrap().authorized_clients,
            vec![client.to_hex()]
        );
    }

    // An old record that does not load may load later: every access waits,
    // and nothing is deleted.
    #[test]
    fn a_transient_read_error_on_the_old_record_waits() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, None);
        let bytes = old_record_bytes(&mem).unwrap();
        mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert!(mobile.get_bunker_config().is_err());
        assert!(with_bunker_config(&mobile, &group_b(), |_| Ok(())).is_err());
        assert_eq!(old_record_bytes(&mem), Some(bytes));
        assert_eq!(grants_of(&storage, None), vec![client.to_hex()]);

        *mem.unreadable.lock().unwrap() = None;
        mobile.get_bunker_config().unwrap();
        assert_inherited(&storage, &group(), &legacy, &client);
        assert_global_cleared(&storage);
    }

    // Once the old record's account is known, only that account waits on a
    // fault in its own record. Another one carries on, since the record can
    // never reach it, and the owner inherits once the fault clears.
    #[test]
    fn an_owner_whose_record_is_unreadable_blocks_only_that_owner() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, Some(GROUP_B));
        mem.corrupt(&crate::bunker_config_key(&group_b()));
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        save_listed(&mobile, &[]);
        assert!(with_bunker_config(&mobile, &group_b(), |_| Ok(())).is_err());
        let old = load_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY)
            .unwrap()
            .unwrap();
        assert_eq!(old.migrated_to, Some(group_b()));

        *mem.unreadable.lock().unwrap() = None;
        with_bunker_config(&mobile, &group_b(), |_| Ok(())).unwrap();
        assert_inherited(&storage, &group_b(), &legacy, &client);
        assert_global_cleared(&storage);
    }

    // A set-aside share named by the scope, or with no scope by the stored
    // pointer, keeps the old state, even with the platform inferring the
    // other share: given to that share, the old clients would reach its key.
    #[test]
    fn a_set_aside_owner_keeps_the_old_state() {
        for by_scope in [true, false] {
            let mem = Arc::new(MemStorage::default());
            mem.hold(&[&group(), &group_b()]);
            mem.infer_single.store(true, Ordering::Release);
            mem.quarantine_share_by_key(group()).unwrap();
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let client = nostr_sdk::Keys::generate().public_key();
            let legacy = write_legacy(&storage, &client, by_scope.then_some(GROUP));
            if by_scope {
                mem.set_active_share_key(Some(group_b())).unwrap();
            }
            let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

            let read = mobile.get_bunker_config().unwrap();
            assert_eq!(read.account, Some(group_b()), "scope {by_scope}");
            assert!(read.authorized_clients.is_empty(), "scope {by_scope}");
            assert!(
                config_of(&storage, &group_b()).is_none(),
                "scope {by_scope}"
            );
            assert!(grants_of(&storage, Some(&group_b())).is_empty());
            assert_inherited(&storage, &group(), &legacy, &client);
            assert_global_cleared(&storage);
        }
    }

    /// Lists `client` for `group` with keys, a grant, a listing in flight
    /// and relays of its own, returning its transport key.
    fn seed_account(mobile: &KeepMobile, group: [u8; 32], client: &PublicKey) -> [u8; 32] {
        let hex_group = hex::encode(group);
        with_bunker_config(mobile, &hex_group, |stored| {
            stored.authorized_clients = vec![client.to_hex()];
            persist_bunker_config(
                &mobile.storage,
                &crate::bunker_config_key(&hex_group),
                stored,
            )
        })
        .unwrap();
        let (transport, _) = load_or_create_bunker_keys(mobile, &hex_group).unwrap();
        let key = crate::relay_config_key(Some(&hex_group));
        let mut relays = crate::persistence::load_relay_config(&mobile.storage, &key)
            .unwrap()
            .unwrap_or_default();
        relays.frost_relays = vec!["wss://kept.example.com".into()];
        crate::persistence::persist_relay_config(&mobile.storage, &key, &relays).unwrap();
        mobile
            .persist_bunker_permissions(
                &hex_group,
                vec![remembered(client)],
                &grant_scope(&transport, &group).unwrap(),
                || true,
            )
            .unwrap();
        mobile.nostrconnect_listings.lock().unwrap().insert(
            (hex_group, *client),
            NostrconnectListing {
                id: 1,
                state: ListingState::Unfinished,
            },
        );
        *transport
    }

    fn assert_erased(storage: &Arc<dyn SecureStorage>, mobile: &KeepMobile, client: &PublicKey) {
        assert!(config_of(storage, &group()).is_none());
        let relays = relay_record(storage, Some(&group())).unwrap();
        assert!(relays.bunker_permissions.is_empty());
        assert!(relays.bunker_permissions_scope.is_none());
        assert_eq!(
            relays.frost_relays,
            vec!["wss://kept.example.com".to_string()]
        );
        assert!(!mobile
            .nostrconnect_listings
            .lock()
            .unwrap()
            .contains_key(&(group(), *client)));
    }

    fn assert_kept(
        storage: &Arc<dyn SecureStorage>,
        mobile: &KeepMobile,
        client: &PublicKey,
        transport: [u8; 32],
    ) {
        let b = config_of(storage, &group_b()).unwrap();
        assert_eq!(b.authorized_clients, vec![client.to_hex()]);
        assert_eq!(b.transport_secret, Some(hex::encode(transport)));
        assert_eq!(grants_of(storage, Some(&group_b())), vec![client.to_hex()]);
        assert!(mobile
            .nostrconnect_listings
            .lock()
            .unwrap()
            .contains_key(&(group_b(), *client)));
    }

    // Deleting a share, by key, as the legacy share or as a lost one set
    // aside, deletes its bunker config and grants, also when the delete
    // fails part way, and leaves the other account's. The share imported
    // again starts with a new key and no clients.
    #[test]
    fn deleting_a_share_erases_its_bunker_state() {
        for (way, fail) in [
            ("by key", false),
            ("by key", true),
            ("legacy", false),
            ("lost", false),
        ] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            let client = nostr_sdk::Keys::generate().public_key();
            let a_transport = seed_account(&mobile, GROUP, &client);
            let b_transport = seed_account(&mobile, GROUP_B, &client);
            match way {
                "by key" => {
                    if fail {
                        *mem.fail_deletes_to.lock().unwrap() = Some(group());
                    }
                    assert_eq!(mobile.delete_share_by_key(group()).is_err(), fail);
                }
                "legacy" => {
                    mem.hold(&[&group_b()]);
                    *mem.legacy.lock().unwrap() = Some(group());
                    mobile.delete_share().unwrap();
                }
                _ => {
                    mem.quarantine_share_by_key(group()).unwrap();
                    assert!(matches!(
                        mobile.discard_lost_share(group()).unwrap(),
                        crate::QuarantineDiscard::Discarded { .. }
                    ));
                }
            }
            assert_erased(&storage, &mobile, &client);
            assert_kept(&storage, &mobile, &client, b_transport);

            switch_to(&mem, &mobile, &group());
            assert!(mobile
                .get_bunker_config()
                .unwrap()
                .authorized_clients
                .is_empty());
            let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
            assert_ne!(*transport, a_transport, "{way} {fail}");
        }
    }

    // A per-account record already written while the old one is still
    // there wins: the old one is dropped and the account's is left as it
    // was.
    #[test]
    fn an_existing_account_record_wins_over_the_old_one() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, None);
        let own = StoredBunkerConfig {
            authorized_clients: vec!["ab".repeat(32)],
            transport_secret: Some(hex::encode([7u8; 32])),
            connect_secret: Some("beef".into()),
            ..StoredBunkerConfig::default()
        };
        persist_bunker_config(&storage, &bunker_key(), &own).unwrap();
        let before = mem.data.lock().unwrap().get(&bunker_key()).cloned();
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert_eq!(
            mobile.get_bunker_config().unwrap().authorized_clients,
            own.authorized_clients
        );
        assert_eq!(mem.data.lock().unwrap().get(&bunker_key()).cloned(), before);
        assert!(old_record_bytes(&mem).is_none());
        assert!(!holds_secret(&mem, "c0ffee"));
    }

    // An accept made for an account the running bunker does not serve is
    // refused before it touches anything.
    #[test]
    fn an_accept_for_another_account_is_refused_and_lists_nothing() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        let uri = nostrconnect_uri(&client, &[&client_url], "");
        let before = mem.data.lock().unwrap().clone();

        assert!(matches!(
            starter.accept_nostrconnect(uri.clone(), None, Some(group_b())),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(mobile.nostrconnect_listings.lock().unwrap().is_empty());
        assert!(!engine_lists(&starter, &client));
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());

        starter
            .accept_nostrconnect(uri, None, Some(group().to_uppercase()))
            .unwrap();
        assert!(engine_lists(&starter, &client));
        starter.stop_bunker();
    }

    // The URL of a server serving another account than the active one is
    // not given out.
    #[test]
    fn the_url_of_another_accounts_server_reads_as_not_running() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);

        assert_eq!(starter.get_bunker_url(), Some(String::new()));
        mem.set_active_share_key(Some(group_b())).unwrap();
        assert_eq!(starter.get_bunker_url(), None);
        mem.set_active_share_key(Some(group())).unwrap();
        assert_eq!(starter.get_bunker_url(), Some(String::new()));
        starter.stop_bunker();
        assert_eq!(starter.get_bunker_url(), None);
    }

    // A start that read a node before the share was deleted creates no keys
    // for it afterwards: the delete moved the generation first.
    #[test]
    fn a_start_racing_a_delete_writes_no_keys_back() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        let generation = *mobile.live_generation.borrow();

        mobile.delete_share_by_key(group()).unwrap();
        assert!(matches!(
            super::load_or_create_bunker_keys(&mobile, &group(), generation),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(config_of(&storage, &group()).is_none());
        assert!(!mem.data.lock().unwrap().contains_key(&bunker_key()));
    }

    // An old record that never loads holds every account back until the
    // user discards it. Revoking every client, which an account switch
    // does, leaves it, and once it is discarded each account works.
    #[test]
    fn an_old_record_that_never_loads_goes_only_when_discarded() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, Some(GROUP));
        mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        assert!(mobile.get_bunker_config().is_err());
        assert!(handler.revoke_all_clients(None).is_err());
        assert!(old_record_bytes(&mem).is_some());
        assert!(matches!(
            handler.discard_unreadable_bunker_record(Some(group_b()), None),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(old_record_bytes(&mem).is_some());

        handler
            .discard_unreadable_bunker_record(Some(group()), None)
            .unwrap();
        assert!(old_record_bytes(&mem).is_none());
        handler.revoke_all_clients(None).unwrap();
        assert_global_grants_cleared(&storage);
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        switch_to(&mem, &mobile, &group_b());
        save_listed(&mobile, &[client]);
        assert_eq!(
            mobile.get_bunker_config().unwrap().authorized_clients,
            vec![client.to_hex()]
        );
    }

    fn assert_global_grants_cleared(storage: &Arc<dyn SecureStorage>) {
        let global = relay_record(storage, None).unwrap();
        assert!(global.bunker_permissions.is_empty());
        assert!(global.bunker_permissions_scope.is_none());
    }

    // Deleting the legacy copy of a share still held under its own key
    // keeps that account's bunker state.
    #[test]
    fn a_legacy_delete_of_a_share_still_held_keeps_its_bunker_state() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        *mem.legacy.lock().unwrap() = Some(group());
        let client = nostr_sdk::Keys::generate().public_key();
        let transport = seed_account(&mobile, GROUP, &client);

        mobile.delete_share().unwrap();
        let kept = config_of(&storage, &group()).unwrap();
        assert_eq!(kept.authorized_clients, vec![client.to_hex()]);
        assert_eq!(kept.transport_secret, Some(hex::encode(transport)));
        assert_eq!(grants_of(&storage, Some(&group())), vec![client.to_hex()]);
    }

    // A delete whose share does not go has erased its bunker state first,
    // so the share it left starts afresh.
    #[test]
    fn a_delete_that_removes_nothing_has_erased_the_bunker_state() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        *mem.fail_deletes_before.lock().unwrap() = Some(group());

        assert!(mobile.delete_share_by_key(group()).is_err());
        assert!(mem.held().contains(&group()));
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert!(!mobile
            .nostrconnect_listings
            .lock()
            .unwrap()
            .contains_key(&(group(), client)));
    }

    // An old record not yet moved goes with the share deleted, never to the
    // share left: whether the deleted share is the active account it would
    // have gone to, or no account can be told and it is bound to the share
    // deleted.
    #[test]
    fn an_unmoved_old_record_goes_with_the_deleted_share() {
        for with_pointer in [true, false] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            if !with_pointer {
                mem.set_active_share_key(None).unwrap();
            }
            let client = nostr_sdk::Keys::generate().public_key();
            write_legacy(&storage, &client, None);

            mobile.delete_share_by_key(group()).unwrap();
            assert!(old_record_bytes(&mem).is_none(), "pointer {with_pointer}");
            assert!(!holds_secret(&mem, "c0ffee"), "pointer {with_pointer}");
            assert!(config_of(&storage, &group()).is_none());
            mem.set_active_share_key(Some(group_b())).unwrap();
            assert!(
                mobile
                    .get_bunker_config()
                    .unwrap()
                    .authorized_clients
                    .is_empty(),
                "pointer {with_pointer}"
            );
            assert!(BunkerHandler::new(Arc::clone(&mobile))
                .list_bunker_clients(None)
                .unwrap()
                .is_empty());
            let (transport, _) = load_or_create_bunker_keys(&mobile, &group_b()).unwrap();
            assert_ne!(*transport, [5u8; 32], "pointer {with_pointer}");
            assert!(grants_of(&storage, Some(&group_b())).is_empty());
        }
    }

    // A passing registry fault while the pointer names another account does
    // not bind the old record to the share being deleted: once the fault
    // clears, the pointed account inherits it.
    #[test]
    fn a_passing_fault_during_a_delete_leaves_the_old_record_to_the_pointed_account() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, None);
        mem.registry_reads_before_fault.store(1, Ordering::Release);
        mem.registry_faults.store(1, Ordering::Release);

        mobile.delete_share_by_key(group()).unwrap();
        assert_eq!(mem.registry_faults.load(Ordering::Acquire), 0);
        assert!(config_of(&storage, &group()).is_none());
        mobile.get_bunker_config().unwrap();
        assert_inherited(&storage, &group_b(), &legacy, &client);
        assert!(config_of(&storage, &group()).is_none());
        assert_global_cleared(&storage);
    }

    // An old record that will not load refuses every bunker call with its
    // own error, until it is discarded.
    #[test]
    fn an_old_record_that_will_not_load_has_its_own_error() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, Some(GROUP));
        mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let unreadable = |result: Result<(), KeepMobileError>, call: &str| {
            assert!(
                matches!(result, Err(KeepMobileError::BunkerLegacyRecordUnreadable)),
                "{call}: {result:?}"
            )
        };

        unreadable(mobile.get_bunker_config().map(|_| ()), "get");
        unreadable(
            mobile.save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: Vec::new(),
                revision: None,
                account: None,
            }),
            "save",
        );
        unreadable(
            super::load_or_create_bunker_keys(&mobile, &group(), *mobile.live_generation.borrow())
                .map(|_| ()),
            "start",
        );
        unreadable(handler.list_bunker_clients(None).map(|_| ()), "list");
        unreadable(handler.revoke_client(client.to_hex(), None), "revoke");
        unreadable(handler.revoke_all_clients(None), "revoke all");
        unreadable(handler.rotate_bunker_credentials(None), "rotate");
        unreadable(
            with_bunker_config(&mobile, &group_b(), |_| Ok(())),
            "another account",
        );

        handler
            .discard_unreadable_bunker_record(None, None)
            .unwrap();
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        handler.list_bunker_clients(None).unwrap();
    }

    // Every other reason a bunker call waits keeps its own error.
    #[test]
    fn other_blocked_bunker_calls_keep_their_own_errors() {
        let not_legacy = |result: Result<(), KeepMobileError>, case: &str| {
            assert!(
                matches!(result, Err(KeepMobileError::StorageError { .. })),
                "{case}: {result:?}"
            )
        };

        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        mem.pointer_unreadable.store(true, Ordering::Release);
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        not_legacy(mobile.get_bunker_config().map(|_| ()), "pointer fault");

        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(None).unwrap();
        let storage: Arc<dyn SecureStorage> = mem.clone();
        write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        not_legacy(
            with_bunker_config(&mobile, &group(), |_| Ok(())),
            "owner unknown",
        );

        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        write_legacy(
            &storage,
            &nostr_sdk::Keys::generate().public_key(),
            Some(GROUP_B),
        );
        mem.corrupt(&crate::bunker_config_key(&group_b()));
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        not_legacy(
            with_bunker_config(&mobile, &group_b(), |_| Ok(())),
            "owner record unreadable",
        );
    }

    // A save that resolved an account which a delete then took away writes
    // nothing back for it.
    #[test]
    fn a_save_for_an_account_deleted_meanwhile_writes_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        // The first read under the config lock, after the save resolved
        // `group()`.
        let deleting = Arc::clone(&mem);
        *mem.on_load.lock().unwrap() = Some((
            bunker_key(),
            Box::new(move || {
                deleting.hold(&[&group_b()]);
                deleting.set_active_share_key(Some(group_b())).unwrap();
            }),
        ));
        assert!(matches!(
            mobile.save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: vec!["ab".repeat(32)],
                revision: None,
                account: None,
            }),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(mem.on_load.lock().unwrap().is_none());
        assert!(config_of(&storage, &group()).is_none());
        assert!(config_of(&storage, &group_b()).is_none());
    }

    // A group list naming anything other than a lowercase group reads as
    // corrupt, and an absent one as empty.
    #[test]
    fn a_group_list_with_an_entry_that_is_no_group_reads_as_corrupt() {
        let (mem, storage, mobile) = mem_mobile();
        let key = crate::BUNKER_LEGACY_OWNER_KEY;
        assert_eq!(
            crate::persistence::load_group_set(&storage, key).unwrap(),
            Some(vec![])
        );
        for entries in [
            vec!["not a group".to_string()],
            vec![group(), "AB".repeat(32)],
            vec![group()[..62].to_string()],
        ] {
            mem.data
                .lock()
                .unwrap()
                .insert(key.into(), serde_json::to_vec(&entries).unwrap());
            assert_eq!(
                crate::persistence::load_group_set(&storage, key).unwrap(),
                None,
                "{entries:?}"
            );
            assert!(matches!(
                BunkerHandler::new(Arc::clone(&mobile)).legacy_bunker_owner(),
                Err(KeepMobileError::BunkerLegacyOwnerUnreadable)
            ));
        }
        crate::persistence::persist_group_set(&storage, key, &[group_b()]).unwrap();
        assert_eq!(
            crate::persistence::load_group_set(&storage, key).unwrap(),
            Some(vec![group_b()])
        );
    }

    /// Puts a node on share 1 of a new 2-of-2 group live in `mobile`, as
    /// `initialize` leaves it, and returns the group.
    fn install_node(mobile: &KeepMobile) -> String {
        use keep_core::frost::{ThresholdConfig, TrustedDealer};
        let (mut shares, _) = TrustedDealer::new(ThresholdConfig::new(2, 2).unwrap())
            .generate("start account")
            .unwrap();
        let share = shares.remove(0);
        let group = hex::encode(share.group_pubkey());
        let bus = keep_frost_net::test_support::MemoryBus::new();
        let node = keep_frost_net::KfpNode::with_transport(
            share,
            bus.transport() as Arc<dyn keep_frost_net::CosignTransport>,
            None,
            None,
        )
        .unwrap();
        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = Some(Arc::new(node)) });
        group
    }

    // A start naming an account refuses, stopping and writing nothing, when
    // the node is on another account, another account is active, or the
    // named account's bunker is turned off.
    #[test]
    fn a_start_for_an_account_it_would_not_serve_is_refused() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = install_node(&mobile);
        mem.hold(&[&node_group, &group_b()]);
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        save_listed(&mobile, &[]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let start = |account: String| {
            let data = mem.data.lock().unwrap().clone();
            let generation = *mobile.live_generation.borrow();
            let result = handler.start_bunker(
                vec!["wss://relay.example".into()],
                Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
                Some(account),
            );
            assert_eq!(*mem.data.lock().unwrap(), data, "a refused start writes");
            assert_eq!(*mobile.live_generation.borrow(), generation);
            assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
            result
        };

        mem.set_active_share_key(Some(group_b())).unwrap();
        assert!(
            matches!(start(group_b()), Err(KeepMobileError::BunkerConfigChanged)),
            "the node is on another account"
        );
        let data = mem.data.lock().unwrap().clone();
        assert!(
            matches!(
                handler.start_bunker_with_proxy(
                    vec!["wss://relay.example".into()],
                    Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
                    "127.0.0.1".into(),
                    9050,
                    Some(group_b()),
                ),
                Err(KeepMobileError::BunkerConfigChanged)
            ),
            "a start through a proxy is checked too"
        );
        assert_eq!(*mem.data.lock().unwrap(), data, "a refused start writes");
        assert!(
            matches!(
                start(node_group.to_uppercase()),
                Err(KeepMobileError::BunkerConfigChanged)
            ),
            "another account is active"
        );
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: false,
                authorized_clients: vec![],
                revision: None,
                account: None,
            })
            .unwrap();
        assert!(matches!(
            start(node_group.clone()),
            Err(KeepMobileError::BunkerTurnedOff)
        ));
    }

    // The only share, set aside and confirmed lost, cannot be discarded
    // while the old record's account cannot be told for an unreadable global
    // relay config. Deleting that config, which needs no account, lets the
    // discard through, and the old record and the account's state go with it.
    #[test]
    fn a_last_lost_share_held_back_by_an_unreadable_global_config_can_be_discarded() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        write_legacy(&storage, &client, None);
        mem.corrupt(&crate::relay_config_key(None));
        mem.quarantine_share_by_key(group()).unwrap();
        // As after a restart, with the old record not read yet.
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let refused = mobile.discard_lost_share(group());
        assert!(
            matches!(refused, Err(KeepMobileError::BunkerLegacyRecordUnreadable)),
            "{refused:?}"
        );
        assert!(old_record_bytes(&mem).is_some());

        mobile.delete_relay_config(None).unwrap();
        assert!(matches!(
            mobile.discard_lost_share(group()).unwrap(),
            crate::QuarantineDiscard::Discarded { .. }
        ));
        assert!(old_record_bytes(&mem).is_none());
        assert!(!holds_secret(&mem, "c0ffee"));
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
    }

    fn no_account_active(mobile: &KeepMobile) {
        assert_eq!(mobile.active_bunker_group().unwrap(), None);
        assert!(matches!(
            mobile.require_bunker_group(None),
            Err(KeepMobileError::StorageError { .. })
        ));
    }

    // With the only share set aside and lost and no account active, an old
    // record held back by an unreadable global relay config is discarded
    // without an account. Only the old record goes: every relay config,
    // global and per account, stays as it was, and the lost share can then
    // be discarded.
    #[test]
    fn an_old_record_held_back_is_discarded_with_no_account_active() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        write_legacy(&storage, &client, None);
        mem.corrupt(&crate::relay_config_key(None));
        mem.set_active_share_key(Some(group())).unwrap();
        {
            let _active = mobile.active_share_lock.lock().unwrap();
            assert!(mobile.set_share_aside(group()).unwrap(), "pointer cleared");
        }
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Absent
        ));
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            mobile.discard_lost_share(group()),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        no_account_active(&mobile);
        let mut before = mem.data.lock().unwrap().clone();

        handler
            .discard_unreadable_bunker_record(None, Some(group()))
            .unwrap();

        assert!(old_record_bytes(&mem).is_none());
        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(
            *mem.data.lock().unwrap(),
            before,
            "only the old record goes"
        );
        assert!(before.contains_key(&crate::relay_config_key(None)));
        assert!(before.contains_key(&crate::relay_config_key(Some(&group()))));
        *mem.unreadable.lock().unwrap() = None;
        assert_eq!(
            relay_record(&storage, None).unwrap().frost_relays,
            vec!["wss://kept.example.com".to_string()]
        );
        assert!(matches!(
            mobile.discard_lost_share(group()).unwrap(),
            crate::QuarantineDiscard::Discarded { .. }
        ));
    }

    // An account named for the discard is still checked against the active
    // one, so with none active the discard is refused and nothing changes.
    #[test]
    fn a_discard_naming_an_account_is_refused_with_no_account_active() {
        let (mem, storage, _) = mem_mobile();
        mem.hold(&[&group()]);
        write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        mem.corrupt(&crate::relay_config_key(None));
        mem.quarantine_share_by_key(group()).unwrap();
        mem.set_active_share_key(None).unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        no_account_active(&mobile);
        let before = mem.data.lock().unwrap().clone();

        for account in [group(), group().to_uppercase(), group_b()] {
            assert!(matches!(
                handler.discard_unreadable_bunker_record(Some(account), None),
                Err(KeepMobileError::BunkerConfigChanged)
            ));
        }
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // With no account named and another account held, a pointer that still
    // names a set-aside share or cannot be read refuses the discard, and
    // nothing changes.
    #[test]
    fn a_discard_naming_no_account_is_refused_on_a_set_aside_or_unreadable_pointer() {
        for unreadable in [false, true] {
            let (mem, storage, _) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
            mem.corrupt(&crate::relay_config_key(None));
            mem.quarantine_share_by_key(group()).unwrap();
            mem.set_active_share_key(Some(group())).unwrap();
            if unreadable {
                mem.pointer_unreadable.store(true, Ordering::Release);
            }
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            let before = mem.data.lock().unwrap().clone();

            let result = handler.discard_unreadable_bunker_record(None, None);
            if unreadable {
                assert!(
                    matches!(&result, Err(KeepMobileError::StorageError { msg })
                        if msg == "The active account could not be read"),
                    "{result:?}"
                );
            } else {
                assert_refused(&result, BunkerDiscardRefusal::ActiveShareSetAside);
            }
            assert_eq!(*mem.data.lock().unwrap(), before, "unreadable {unreadable}");
            assert!(old_record_bytes(&mem).is_some());
        }
    }

    // With no account active while another account is held, the discard is
    // refused and nothing changes: the global relay config that would name
    // the old record's owner does not read, and the owner may be the account
    // held, which would lose its old clients for good to a passing fault.
    #[test]
    fn a_discard_with_no_account_active_and_another_held_is_refused() {
        let gone = hex::encode([0x77u8; 32]);
        for pointer in [None, Some(gone)] {
            let (mem, storage, _) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            let client = nostr_sdk::Keys::generate().public_key();
            write_legacy(&storage, &client, Some(GROUP_B));
            mem.corrupt(&crate::relay_config_key(None));
            if pointer.is_some() {
                mem.hold(&[&group_b()]);
            }
            mem.set_active_share_key(pointer.clone()).unwrap();
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            no_account_active(&mobile);
            let before = mem.data.lock().unwrap().clone();

            let result = handler.discard_unreadable_bunker_record(None, None);

            assert_refused(&result, BunkerDiscardRefusal::OtherAccountHeld);
            assert_eq!(*mem.data.lock().unwrap(), before, "{pointer:?}");
            assert!(old_record_bytes(&mem).is_some());
        }
    }

    /// A device holding no account, with `set_aside` set aside, `pointer` as
    /// the stored pointer, and an old record held back by an unreadable
    /// global relay config.
    fn nothing_held(set_aside: &[&str], pointer: Option<&str>) -> (Arc<MemStorage>, BunkerHandler) {
        let (mem, storage, _) = mem_mobile();
        mem.hold(set_aside);
        write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        mem.corrupt(&crate::relay_config_key(None));
        for group in set_aside {
            mem.quarantine_share_by_key(group.to_string()).unwrap();
        }
        mem.set_active_share_key(pointer.map(str::to_owned))
            .unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        (mem, BunkerHandler::new(mobile))
    }

    // With no account active and a share registry that cannot be read, the
    // accounts held cannot be told, so the discard is refused and nothing is
    // written.
    #[test]
    fn a_discard_with_no_account_active_and_an_unreadable_registry_is_refused() {
        let (mem, handler) = nothing_held(&[], None);
        let before = mem.data.lock().unwrap().clone();
        mem.registry_faults.store(100, Ordering::Release);

        let result = handler.discard_unreadable_bunker_record(None, None);

        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg })
                if msg == "The share registry cannot be read"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // With no account held, a set-aside share may still own the old record,
    // as the migration gives it to one. So with two set aside the discard is
    // refused whatever the pointer names, and nothing changes.
    #[test]
    fn a_discard_with_another_possible_owner_set_aside_is_refused() {
        let gone = hex::encode([0x77u8; 32]);
        for (set_aside, pointer) in [
            (vec![group(), group_b()], None),
            (vec![group(), group_b()], Some(group())),
            (vec![group(), group_b()], Some(gone.clone())),
        ] {
            let set_aside: Vec<&str> = set_aside.iter().map(String::as_str).collect();
            let (mem, handler) = nothing_held(&set_aside, pointer.as_deref());
            let before = mem.data.lock().unwrap().clone();

            let result = handler.discard_unreadable_bunker_record(None, None);

            assert_refused(&result, BunkerDiscardRefusal::OtherShareSetAside);
            assert_eq!(*mem.data.lock().unwrap(), before);
            assert!(old_record_bytes(&mem).is_some());
        }
    }

    // With no account held and at most one share set aside, the old record
    // can belong to no other account, so it is discarded whether the pointer
    // is absent, names that share in either case, will not read, is
    // malformed, or names an account that is gone. Nothing but adding a
    // share clears such a pointer while none is held, so it must not block
    // this.
    #[test]
    fn a_discard_with_one_share_set_aside_and_nothing_held_goes_through() {
        let upper = group().to_uppercase();
        let gone = hex::encode([0x77u8; 32]);
        let one = [group()];
        let one: &[String] = &one;
        let none: &[String] = &[];
        for (set_aside, pointer, unreadable) in [
            (one, None, false),
            (one, Some(group().as_str()), false),
            (one, Some(upper.as_str()), false),
            (one, Some("not-a-key"), false),
            (one, Some(group().as_str()), true),
            (one, Some(gone.as_str()), false),
            (none, Some(gone.as_str()), false),
        ] {
            let pointer = pointer.map(str::to_owned);
            let set_aside: Vec<&str> = set_aside.iter().map(String::as_str).collect();
            let (mem, handler) = nothing_held(&set_aside, pointer.as_deref());
            if unreadable {
                mem.pointer_unreadable.store(true, Ordering::Release);
            }
            let mut before = mem.data.lock().unwrap().clone();

            handler
                .discard_unreadable_bunker_record(
                    None,
                    set_aside.first().map(|key| key.to_string()),
                )
                .unwrap_or_else(|e| {
                    panic!("{set_aside:?} {pointer:?} unreadable {unreadable}: {e:?}")
                });

            assert!(old_record_bytes(&mem).is_none());
            before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
            assert_eq!(*mem.data.lock().unwrap(), before, "{pointer:?}");
        }
    }

    fn assert_refused(result: &Result<(), KeepMobileError>, expected: BunkerDiscardRefusal) {
        assert!(
            matches!(result, Err(KeepMobileError::BunkerDiscardRefused { reason }) if *reason == expected),
            "expected {expected:?}: {result:?}"
        );
    }

    // With nothing held and the one set-aside share still loading, that
    // share may own the old record and can be restored, so the discard is
    // refused until it is, and nothing changes.
    #[test]
    fn a_discard_with_the_one_set_aside_share_still_loading_is_refused() {
        let (mem, handler) = nothing_held(&[&group()], None);
        mem.restorable.lock().unwrap().push(group());
        let before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(None, Some(group()));

        assert_refused(&result, BunkerDiscardRefusal::RestoreSetAsideFirst);
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // With no account active, shares set aside that cannot be listed may
    // own the old record, so the discard fails as the storage fault it is,
    // and nothing changes.
    #[test]
    fn a_discard_with_no_account_active_and_an_unreadable_set_aside_list_is_refused() {
        let (mem, handler) = nothing_held(&[], None);
        mem.quarantine_list_fails.store(true, Ordering::Release);
        let before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(None, None);

        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg })
                if msg == "the shares set aside cannot be listed"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // With no account active and a legacy single share whose metadata does
    // not read, the discard is refused naming that share, not the registry,
    // and nothing changes.
    #[test]
    fn a_discard_with_no_account_active_and_an_unreadable_legacy_share_names_it() {
        let (mem, handler) = nothing_held(&[], None);
        mem.legacy_unreadable.store(true, Ordering::Release);
        let before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(None, None);

        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg })
                if msg == "The legacy share's metadata cannot be read"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // With an account active, an old record that loads and goes to another
    // account, by the account it names or by its grants' scope, is held
    // back only by the accounts it may not go to not reading. The discard
    // is refused whether the account is named or resolved, while that other
    // account is held or set aside, and nothing changes: its clients and the
    // global grants stay for it. Once it is gone the record goes.
    #[test]
    fn a_discard_with_an_account_active_keeps_another_accounts_record() {
        for by_scope in [false, true] {
            for set_aside in [false, true] {
                for named in [false, true] {
                    let mem = Arc::new(MemStorage::default());
                    mem.hold(&[&group(), &group_b()]);
                    mem.set_active_share_key(Some(group())).unwrap();
                    let storage: Arc<dyn SecureStorage> = mem.clone();
                    let client = nostr_sdk::Keys::generate().public_key();
                    let mut legacy = write_legacy(&storage, &client, by_scope.then_some(GROUP_B));
                    if !by_scope {
                        legacy.migrated_to = Some(group_b());
                        persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy)
                            .unwrap();
                    }
                    mem.corrupt(crate::BUNKER_OLD_RECORD_DISOWNED_KEY);
                    if set_aside {
                        mem.quarantine_share_by_key(group_b()).unwrap();
                    }
                    let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
                    let handler = BunkerHandler::new(Arc::clone(&mobile));
                    let before = mem.data.lock().unwrap().clone();
                    let case = format!("scope {by_scope} set aside {set_aside} named {named}");

                    let result = handler.discard_unreadable_bunker_record(named.then(group), None);

                    let expected = if set_aside {
                        BunkerDiscardRefusal::OtherShareSetAside
                    } else {
                        BunkerDiscardRefusal::OtherAccountHeld
                    };
                    assert!(
                        matches!(&result, Err(KeepMobileError::BunkerDiscardRefused { reason }) if *reason == expected),
                        "{case}: {result:?}"
                    );
                    assert_eq!(*mem.data.lock().unwrap(), before, "{case}");
                    assert_eq!(grants_of(&storage, None), vec![client.to_hex()], "{case}");

                    mem.hold(&[&group()]);
                    mem.quarantined.lock().unwrap().clear();
                    handler
                        .discard_unreadable_bunker_record(named.then(group), None)
                        .unwrap_or_else(|e| panic!("{case}, other gone: {e:?}"));
                    assert!(old_record_bytes(&mem).is_none(), "{case}");
                }
            }
        }
    }

    // With nothing held and the one set-aside share not checked, as when the
    // device was not authenticated, that share may still own the old record,
    // so the discard is refused and nothing changes. Once the platform
    // confirms it lost the discard goes through.
    #[test]
    fn a_discard_with_the_one_set_aside_share_unchecked_is_refused() {
        let (mem, handler) = nothing_held(&[&group()], None);
        mem.unchecked.lock().unwrap().push(group());
        let mut before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(None, Some(group()));

        assert_refused(&result, BunkerDiscardRefusal::SetAsideShareUnchecked);
        assert_eq!(*mem.data.lock().unwrap(), before);

        mem.unchecked.lock().unwrap().clear();
        handler
            .discard_unreadable_bunker_record(None, Some(group()))
            .unwrap();
        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(
            *mem.data.lock().unwrap(),
            before,
            "only the old record goes"
        );
    }

    // With nothing held and the app naming the one set-aside share it
    // unlocked, in either case, that share is probed as without a name: one
    // not checked is refused, one that still loads is restored first, and one
    // confirmed lost lets the discard go through.
    #[test]
    fn a_discard_naming_the_one_set_aside_share_probes_it() {
        let set_aside = hex::encode([0xabu8; 32]);
        for named in [set_aside.clone(), set_aside.to_uppercase()] {
            let (mem, handler) = nothing_held(&[&set_aside], None);
            let mut before = mem.data.lock().unwrap().clone();

            mem.unchecked.lock().unwrap().push(set_aside.clone());
            let result = handler.discard_unreadable_bunker_record(None, Some(named.clone()));
            assert_refused(&result, BunkerDiscardRefusal::SetAsideShareUnchecked);
            mem.unchecked.lock().unwrap().clear();

            mem.restorable.lock().unwrap().push(set_aside.clone());
            let result = handler.discard_unreadable_bunker_record(None, Some(named.clone()));
            assert_refused(&result, BunkerDiscardRefusal::RestoreSetAsideFirst);
            mem.restorable.lock().unwrap().clear();
            assert_eq!(*mem.data.lock().unwrap(), before, "{named}");

            handler
                .discard_unreadable_bunker_record(None, Some(named.clone()))
                .unwrap_or_else(|e| panic!("{named}: {e:?}"));
            before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
            assert_eq!(*mem.data.lock().unwrap(), before, "{named}");
        }
    }

    // With nothing held and the one set-aside share not the one the app
    // unlocked, as when the shares set aside changed since it read them,
    // the discard is refused before that share is probed with the wrong
    // cipher, even though it would read as lost, and nothing changes.
    #[test]
    fn a_discard_naming_another_set_aside_share_is_refused() {
        let (mem, handler) = nothing_held(&[&group_b()], None);
        let before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(None, Some(group()));

        assert_refused(&result, BunkerDiscardRefusal::SetAsideShareChanged);
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
        assert_eq!(*mem.quarantined.lock().unwrap(), vec![group_b()]);
    }

    // No name means the platform saw nothing set aside, so with one share
    // set aside the discard is refused before that share is probed, even
    // though it would read as lost, and nothing changes.
    #[test]
    fn a_discard_naming_no_set_aside_share_with_one_set_aside_is_refused() {
        let (mem, handler) = nothing_held(&[&group_b()], None);
        let before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(None, None);

        assert_refused(&result, BunkerDiscardRefusal::SetAsideShareChanged);
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // The probe target is the set-aside share the discard probes, as listed,
    // and none whenever the discard would not probe: nothing set aside, two
    // set aside, an account held, an account named, or an account active.
    // The set-aside share reads as unchecked, so the discard given the target
    // is refused as unchecked exactly when it probed.
    #[test]
    fn the_probe_target_is_the_share_the_discard_probes() {
        let upper = hex::encode([0xabu8; 32]).to_uppercase();
        let held = |active: Option<String>| {
            let (mem, storage, _) = mem_mobile();
            let set_aside = hex::encode([0x55u8; 32]);
            mem.hold(&[&group(), &group_b(), &set_aside]);
            write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
            mem.corrupt(&crate::relay_config_key(None));
            mem.quarantine_share_by_key(set_aside).unwrap();
            mem.set_active_share_key(active.clone()).unwrap();
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
            if active.is_none() {
                no_account_active(&mobile);
            }
            (mem, BunkerHandler::new(mobile))
        };
        let cases = {
            let (none_mem, none_handler) = nothing_held(&[], None);
            let (one_mem, one_handler) = nothing_held(&[&group()], None);
            let (two_mem, two_handler) = nothing_held(&[&group(), &group_b()], None);
            let (upper_mem, upper_handler) = nothing_held(&[&upper], None);
            let (held_mem, held_handler) = held(None);
            let (named_mem, named_handler) = held(Some(group()));
            let (active_mem, active_handler) = held(Some(group()));
            vec![
                ("none", none_mem, none_handler, None, None),
                ("one", one_mem, one_handler, None, Some(group())),
                ("two", two_mem, two_handler, None, None),
                ("upper", upper_mem, upper_handler, None, Some(upper.clone())),
                ("held", held_mem, held_handler, None, None),
                ("named", named_mem, named_handler, Some(group()), None),
                ("active", active_mem, active_handler, None, None),
            ]
        };
        for (case, mem, handler, account, expected) in cases {
            for key in mem.quarantined.lock().unwrap().clone() {
                mem.unchecked.lock().unwrap().push(key);
            }
            let before = mem.data.lock().unwrap().clone();

            let target = handler
                .old_settings_discard_probe_target(account.clone())
                .unwrap();

            assert_eq!(target, expected, "{case}");
            assert_eq!(
                *mem.data.lock().unwrap(),
                before,
                "{case}: the query writes nothing"
            );
            let result = handler.discard_unreadable_bunker_record(account, target.clone());
            let probed = matches!(
                &result,
                Err(KeepMobileError::BunkerDiscardRefused {
                    reason: BunkerDiscardRefusal::SetAsideShareUnchecked
                })
            );
            assert_eq!(probed, target.is_some(), "{case}: {result:?}");
            assert!(
                !matches!(
                    &result,
                    Err(KeepMobileError::BunkerDiscardRefused {
                        reason: BunkerDiscardRefusal::SetAsideShareChanged
                    })
                ),
                "{case}: {result:?}"
            );
        }
    }

    // The platform asks for the probe target, unlocks that share and passes
    // the target back, and the discard goes through. When the shares set
    // aside change in between, the discard is refused before any probe and
    // nothing changes.
    #[test]
    fn the_probe_target_round_trips_through_the_discard() {
        let (mem, handler) = nothing_held(&[&group_b()], None);
        let mut before = mem.data.lock().unwrap().clone();

        let target = handler.old_settings_discard_probe_target(None).unwrap();
        assert_eq!(target, Some(group_b()));
        handler
            .discard_unreadable_bunker_record(None, target)
            .unwrap();
        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(*mem.data.lock().unwrap(), before);

        let (mem, handler) = nothing_held(&[&group_b()], None);
        let target = handler.old_settings_discard_probe_target(None).unwrap();
        *mem.quarantined.lock().unwrap() = vec![group()];
        let before = mem.data.lock().unwrap().clone();
        let result = handler.discard_unreadable_bunker_record(None, target);
        assert_refused(&result, BunkerDiscardRefusal::SetAsideShareChanged);
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    /// `nothing_held` with `group()` then held and made the active account.
    fn select_account(mem: &MemStorage) {
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group())).unwrap();
    }

    // The app confirmed the discard for the one share set aside, with no
    // account active. When an account is selected before the discard, the
    // confirmation no longer covers it, so the discard is refused before
    // touching that account's record, and the app asks again.
    #[test]
    fn a_discard_naming_a_set_aside_share_after_an_account_is_selected_is_refused() {
        let (mem, handler) = nothing_held(&[&group_b()], None);
        let target = handler.old_settings_discard_probe_target(None).unwrap();
        assert_eq!(target, Some(group_b()));

        select_account(&mem);
        assert_eq!(
            handler.old_settings_discard_probe_target(None).unwrap(),
            None
        );
        let before = mem.data.lock().unwrap().clone();
        let result = handler.discard_unreadable_bunker_record(None, target);

        assert_refused(&result, BunkerDiscardRefusal::SetAsideShareChanged);
        assert_eq!(*mem.data.lock().unwrap(), before);
        assert!(old_record_bytes(&mem).is_some());
    }

    // With no account active, the discard naming the one share set aside
    // still goes through once that share reads as lost.
    #[test]
    fn a_discard_naming_a_set_aside_share_with_no_account_active_goes_through() {
        let (mem, handler) = nothing_held(&[&group_b()], None);
        let target = handler.old_settings_discard_probe_target(None).unwrap();
        let mut before = mem.data.lock().unwrap().clone();

        handler
            .discard_unreadable_bunker_record(None, target)
            .unwrap();

        assert!(old_record_bytes(&mem).is_none());
        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // With an account active and no set-aside share named, the discard runs
    // for that account as before.
    #[test]
    fn a_discard_for_the_active_account_naming_no_set_aside_share_goes_through() {
        let (mem, handler) = nothing_held(&[&group_b()], None);
        select_account(&mem);
        let mut before = mem.data.lock().unwrap().clone();

        handler
            .discard_unreadable_bunker_record(None, None)
            .unwrap();

        assert!(old_record_bytes(&mem).is_none());
        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // A set-aside key stored in upper case matches the name the app passes
    // in lower case, so that share is still probed.
    #[test]
    fn a_discard_naming_an_upper_case_set_aside_key_probes_it() {
        let stored = hex::encode([0xabu8; 32]).to_uppercase();
        let named = stored.to_ascii_lowercase();
        let (mem, handler) = nothing_held(&[&stored], None);
        let mut before = mem.data.lock().unwrap().clone();

        mem.unchecked.lock().unwrap().push(stored.clone());
        let result = handler.discard_unreadable_bunker_record(None, Some(named.clone()));
        assert_refused(&result, BunkerDiscardRefusal::SetAsideShareUnchecked);
        assert_eq!(*mem.data.lock().unwrap(), before);
        mem.unchecked.lock().unwrap().clear();

        handler
            .discard_unreadable_bunker_record(None, Some(named))
            .unwrap();
        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // Naming a set-aside share changes none of the other refusals: with two
    // set aside, or an account held, the discard is refused as without a
    // name, and nothing changes.
    #[test]
    fn a_discard_naming_a_set_aside_share_keeps_the_other_refusals() {
        let (mem, handler) = nothing_held(&[&group(), &group_b()], None);
        let before = mem.data.lock().unwrap().clone();
        let result = handler.discard_unreadable_bunker_record(None, Some(group()));
        assert_refused(&result, BunkerDiscardRefusal::OtherShareSetAside);
        assert_eq!(*mem.data.lock().unwrap(), before);

        let (mem, storage, _) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        write_legacy(
            &storage,
            &nostr_sdk::Keys::generate().public_key(),
            Some(GROUP_B),
        );
        mem.corrupt(&crate::relay_config_key(None));
        mem.set_active_share_key(None).unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        no_account_active(&mobile);
        let before = mem.data.lock().unwrap().clone();
        let result = handler.discard_unreadable_bunker_record(None, Some(group()));
        assert_refused(&result, BunkerDiscardRefusal::OtherAccountHeld);
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // With nothing held and nothing set aside, no account can own the old
    // record, so naming a share that is no longer set aside still lets the
    // discard go through.
    #[test]
    fn a_discard_naming_a_share_with_none_set_aside_goes_through() {
        let (mem, handler) = nothing_held(&[], None);
        let mut before = mem.data.lock().unwrap().clone();

        handler
            .discard_unreadable_bunker_record(None, Some(group()))
            .unwrap();

        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // With an account named, the set-aside name is not checked against the
    // shares set aside, so one naming a share that is not there does not
    // hold the discard back.
    #[test]
    fn a_discard_naming_an_account_ignores_the_set_aside_name() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        write_legacy(
            &storage,
            &nostr_sdk::Keys::generate().public_key(),
            Some(GROUP),
        );
        mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
        mem.quarantine_share_by_key(group_b()).unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(mobile);

        handler
            .discard_unreadable_bunker_record(Some(group()), Some(hex::encode([0x77u8; 32])))
            .unwrap();

        assert!(old_record_bytes(&mem).is_none());
    }

    // A set-aside name that is not a 64-character hex group pubkey is
    // refused before anything is read, with or without an account, and
    // nothing changes, even where the discard would otherwise go through.
    #[test]
    fn a_discard_with_a_malformed_set_aside_name_is_refused() {
        let short = "ab".repeat(31);
        let not_hex = "zz".repeat(32);
        for name in ["", short.as_str(), not_hex.as_str()] {
            for account in [None, Some(group())] {
                let (mem, handler) = nothing_held(&[&group()], None);
                let before = mem.data.lock().unwrap().clone();

                let result =
                    handler.discard_unreadable_bunker_record(account.clone(), Some(name.into()));

                assert!(
                    matches!(&result, Err(KeepMobileError::InvalidShare { .. })),
                    "{name:?} {account:?}: {result:?}"
                );
                assert_eq!(*mem.data.lock().unwrap(), before, "{name:?} {account:?}");
            }
        }
    }

    // With an account active, an old record that does not load or names a
    // malformed account is discarded, but global grants scoped to another
    // account held or set aside stay, and the next move gives them to that
    // account alone. Grants scoped to the active account or to none go with
    // the record as before.
    #[test]
    fn a_discard_keeps_global_grants_scoped_to_another_account() {
        for unloadable in [false, true] {
            for (scope, keeps, b_set_aside) in [
                (Some(GROUP_B), true, false),
                (Some(GROUP_B), true, true),
                (Some(GROUP), false, false),
                (None, false, false),
            ] {
                let mem = Arc::new(MemStorage::default());
                mem.hold(&[&group(), &group_b()]);
                mem.set_active_share_key(Some(group())).unwrap();
                let storage: Arc<dyn SecureStorage> = mem.clone();
                let client = nostr_sdk::Keys::generate().public_key();
                let mut legacy = write_legacy(&storage, &client, scope);
                if unloadable {
                    mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
                } else {
                    legacy.migrated_to = Some("not-a-key".into());
                    persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy)
                        .unwrap();
                }
                if b_set_aside {
                    mem.quarantine_share_by_key(group_b()).unwrap();
                }
                let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
                let handler = BunkerHandler::new(Arc::clone(&mobile));
                let case = format!(
                    "unloadable {unloadable} scope {:?} set aside {b_set_aside}",
                    scope.map(hex::encode)
                );

                handler
                    .discard_unreadable_bunker_record(Some(group()), None)
                    .unwrap_or_else(|e| panic!("{case}: {e:?}"));

                assert!(old_record_bytes(&mem).is_none(), "{case}");
                if !keeps {
                    assert_global_grants_cleared(&storage);
                    continue;
                }
                assert_eq!(grants_of(&storage, None), vec![client.to_hex()], "{case}");
                *mem.unreadable.lock().unwrap() = None;
                mobile.get_bunker_config().unwrap();
                assert_global_grants_cleared(&storage);
                assert!(grants_of(&storage, Some(&group())).is_empty(), "{case}");
                assert_eq!(
                    grants_of(&storage, Some(&group_b())),
                    vec![client.to_hex()],
                    "{case}"
                );
            }
        }
    }

    // With an account active, an old record that loads with no account named
    // and is held back by the accounts it may not go to is refused as a
    // storage fault while the account its grants' scope names cannot be
    // told, and nothing changes.
    #[test]
    fn a_discard_whose_record_owner_cannot_be_told_is_refused() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group())).unwrap();
        let storage: Arc<dyn SecureStorage> = mem.clone();
        write_legacy(
            &storage,
            &nostr_sdk::Keys::generate().public_key(),
            Some(GROUP_B),
        );
        mem.corrupt(crate::BUNKER_OLD_RECORD_DISOWNED_KEY);
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let faulting = Arc::clone(&mem);
        *mem.on_load.lock().unwrap() = Some((
            crate::relay_config_key(None),
            Box::new(move || {
                faulting
                    .registry_faults
                    .store(usize::MAX, Ordering::Release);
            }),
        ));
        let before = mem.data.lock().unwrap().clone();

        let result = handler.discard_unreadable_bunker_record(Some(group()), None);

        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg })
                if msg == "The account the bunker settings from before accounts go to cannot be told"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // With an account active, an old record that goes to that account is
    // still discarded while the accounts it may not go to do not read.
    #[test]
    fn a_discard_with_an_account_active_drops_its_own_record() {
        for named in [false, true] {
            let mem = Arc::new(MemStorage::default());
            mem.hold(&[&group(), &group_b()]);
            mem.set_active_share_key(Some(group())).unwrap();
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let client = nostr_sdk::Keys::generate().public_key();
            let mut legacy = write_legacy(&storage, &client, None);
            legacy.migrated_to = Some(group().to_uppercase());
            persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
            mem.corrupt(crate::BUNKER_OLD_RECORD_DISOWNED_KEY);
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
            let handler = BunkerHandler::new(Arc::clone(&mobile));

            handler
                .discard_unreadable_bunker_record(named.then(group), None)
                .unwrap_or_else(|e| panic!("named {named}: {e:?}"));

            assert!(old_record_bytes(&mem).is_none(), "named {named}");
        }
    }

    // A set-aside whose pointer clear fails leaves the pointer naming the
    // set-aside share. With it the only share, the lost-share discard is
    // held back by the old record, and the discard of the record must not
    // be refused for that pointer, or neither can ever run.
    #[test]
    fn a_pointer_left_on_the_last_set_aside_share_does_not_block_the_discard() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        write_legacy(&storage, &client, None);
        mem.corrupt(&crate::relay_config_key(None));
        mem.set_active_share_key(Some(group())).unwrap();
        mem.fail_pointer_writes.store(true, Ordering::Release);
        {
            let _active = mobile.active_share_lock.lock().unwrap();
            assert!(mobile.set_share_aside(group()).is_err());
        }
        mem.fail_pointer_writes.store(false, Ordering::Release);
        assert_eq!(mobile.list_quarantined_shares().unwrap(), vec![group()]);
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Found { value } if value == group()
        ));
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            mobile.discard_lost_share(group()),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        let mut before = mem.data.lock().unwrap().clone();

        handler
            .discard_unreadable_bunker_record(None, Some(group()))
            .unwrap();

        before.remove(crate::BUNKER_CONFIG_STORAGE_KEY);
        assert_eq!(
            *mem.data.lock().unwrap(),
            before,
            "only the old record goes"
        );
        assert!(matches!(
            mobile.discard_lost_share(group()).unwrap(),
            crate::QuarantineDiscard::Discarded {
                cleared_active_pointer: true
            }
        ));
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Absent
        ));
    }

    // With no account active and nothing held back, the discard does
    // nothing: an absent old record stays absent, and one that loads and
    // can be given to an account stays for its move.
    #[test]
    fn a_discard_with_no_account_active_and_nothing_held_back_changes_nothing() {
        for with_record in [false, true] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[]);
            mem.set_active_share_key(None).unwrap();
            if with_record {
                write_legacy(
                    &storage,
                    &nostr_sdk::Keys::generate().public_key(),
                    Some(GROUP),
                );
            }
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            no_account_active(&mobile);
            let before = mem.data.lock().unwrap().clone();

            handler
                .discard_unreadable_bunker_record(None, None)
                .unwrap();

            assert_eq!(*mem.data.lock().unwrap(), before, "record {with_record}");
            assert_eq!(old_record_bytes(&mem).is_some(), with_record);
        }
    }

    // An account with no record of its own is not started on an old record
    // whose scope gives it to another account, nor while that scope cannot
    // be read: the start is refused, and nothing is written, keys included.
    #[test]
    fn a_start_on_an_old_record_scoped_to_another_account_is_refused() {
        for scope_unreadable in [false, true] {
            let mem = Arc::new(MemStorage::default());
            let storage: Arc<dyn SecureStorage> = mem.clone();
            write_legacy(
                &storage,
                &nostr_sdk::Keys::generate().public_key(),
                Some(GROUP_B),
            );
            if scope_unreadable {
                mem.corrupt(&crate::relay_config_key(None));
            }
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
            let node_group = install_node(&mobile);
            mem.hold(&[&node_group, &group_b()]);
            mem.set_active_share_key(Some(node_group.clone())).unwrap();
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            let read_only = handler.stored_bunker_enabled(&node_group);
            if scope_unreadable {
                assert!(
                    matches!(
                        read_only,
                        Err(KeepMobileError::BunkerLegacyRecordUnreadable)
                    ),
                    "{read_only:?}"
                );
            } else {
                assert!(!read_only.unwrap(), "the old record is another account's");
            }
            let data = mem.data.lock().unwrap().clone();
            let result = handler.start_bunker(
                vec!["wss://relay.example".into()],
                Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
                Some(node_group.clone()),
            );
            if scope_unreadable {
                assert!(
                    matches!(result, Err(KeepMobileError::BunkerLegacyRecordUnreadable)),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(&result, Err(KeepMobileError::BunkerTurnedOff)),
                    "{result:?}"
                );
            }
            assert_eq!(
                *mem.data.lock().unwrap(),
                data,
                "a refused start writes, scope unreadable {scope_unreadable}"
            );
            assert!(config_of(&storage, &node_group).is_none());
            assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
        }
    }

    // A start naming no account still refuses to serve one whose bunker is
    // turned off, once its record is settled.
    #[test]
    fn a_start_naming_no_account_refuses_a_turned_off_bunker() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = install_node(&mobile);
        mem.hold(&[&node_group]);
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: false,
                authorized_clients: vec![],
                revision: None,
                account: None,
            })
            .unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let result = handler.start_bunker(
            vec!["wss://relay.example".into()],
            Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
            None,
        );
        assert!(
            matches!(&result, Err(KeepMobileError::BunkerTurnedOff)),
            "{result:?}"
        );
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
        assert!(handler.live_handler(&node_group).is_none());
        assert!(handler.get_bunker_url().is_none());
    }

    // An old record not moved yet answers for the account a start names, and
    // a start it refuses moves and writes nothing.
    #[test]
    fn a_start_refused_by_an_unmoved_old_record_moves_nothing() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mut legacy = write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        legacy.enabled = false;
        persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let node_group = install_node(&mobile);
        mem.hold(&[&node_group]);
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let data = mem.data.lock().unwrap().clone();
        let result = handler.start_bunker(
            vec!["wss://relay.example".into()],
            Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
            Some(node_group.clone()),
        );
        assert!(
            matches!(&result, Err(KeepMobileError::BunkerTurnedOff)),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), data, "a refused start writes");
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
    }

    // A delete whose first read of the old record's account fails, and whose
    // own read of the global relay config then succeeds, binds the record
    // to the account its scope names rather than the one deleted.
    #[test]
    fn a_delete_binds_the_old_record_to_the_account_its_scope_names() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        let legacy = write_legacy(&storage, &client, Some(GROUP_B));
        mem.registry_reads_before_fault.store(1, Ordering::Release);
        mem.registry_faults.store(1, Ordering::Release);

        mobile.delete_share_by_key(group()).unwrap();
        assert_eq!(mem.registry_faults.load(Ordering::Acquire), 0);
        assert!(config_of(&storage, &group()).is_none());
        mem.set_active_share_key(Some(group_b())).unwrap();
        mobile.get_bunker_config().unwrap();
        assert_inherited(&storage, &group_b(), &legacy, &client);
    }

    // A rollback for an account whose bunker record is gone, as after a
    // delete, writes no record back and still lets go of the listing.
    #[test]
    fn a_rollback_for_a_deleted_account_writes_no_record() {
        let (_mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        mobile.nostrconnect_listings.lock().unwrap().insert(
            (group(), client),
            NostrconnectListing {
                id: 1,
                state: ListingState::RollingBack,
            },
        );
        super::roll_back_listing(&mobile, &group(), &client).unwrap();
        assert!(config_of(&storage, &group()).is_none());
        assert!(mobile.nostrconnect_listings.lock().unwrap().is_empty());
    }

    // A server started for an account no longer active by the time it is
    // published is refused rather than published.
    #[test]
    fn a_start_for_an_account_switched_away_before_publishing_is_refused() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        save_listed(&mobile, &[]);
        let client = nostr_sdk::Keys::generate().public_key();
        let (engine, _) = engine_knowing(&client);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let publish = |account: &str| {
            handler.publish_server(
                "bunker://".into(),
                &engine,
                Arc::new(AtomicBool::new(true)),
                *mobile.live_generation.borrow(),
                &group(),
                tokio::sync::oneshot::channel().0,
                Some(account),
                "",
            )
        };
        mem.set_active_share_key(Some(group_b())).unwrap();
        assert!(matches!(
            publish(&group()),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(handler.live_handler(&group()).is_none());
        assert!(handler.bunker_url.lock().unwrap().is_none());
        mem.set_active_share_key(Some(group())).unwrap();
        publish(&group()).unwrap();
        assert!(handler.live_handler(&group()).is_some());
    }

    // A turn-off saved after a start's check and before it publishes stops
    // the publish.
    #[test]
    fn a_turn_off_during_a_start_stops_its_publish() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = install_node(&mobile);
        mem.hold(&[&node_group]);
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        save_listed(&mobile, &[]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let checked = mobile
            .runtime
            .block_on(handler.check_start_account(None))
            .unwrap();
        assert_eq!(checked.as_deref(), Some(node_group.as_str()));
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: false,
                authorized_clients: vec![],
                revision: None,
                account: None,
            })
            .unwrap();
        let (engine, _) = engine_knowing(&nostr_sdk::Keys::generate().public_key());
        let published = handler.publish_server(
            "bunker://".into(),
            &engine,
            Arc::new(AtomicBool::new(true)),
            *mobile.live_generation.borrow(),
            &node_group,
            tokio::sync::oneshot::channel().0,
            Some(&node_group),
            "",
        );
        assert!(
            matches!(&published, Err(KeepMobileError::BunkerTurnedOff)),
            "{published:?}"
        );
        assert!(handler.live_handler(&node_group).is_none());
        assert!(handler.get_bunker_url().is_none());
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
    }

    // Every start serves only the active account: with two shares held and
    // no pointer, an unnamed start is refused and writes nothing, while a
    // sole share with no pointer is the active account and passes.
    #[test]
    fn an_unnamed_start_serves_only_the_active_account() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = install_node(&mobile);
        mem.hold(&[&node_group]);
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        save_listed(&mobile, &[]);
        mem.set_active_share_key(None).unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let check = || mobile.runtime.block_on(handler.check_start_account(None));
        assert_eq!(check().unwrap().as_deref(), Some(node_group.as_str()));

        mem.hold(&[&node_group, &group_b()]);
        let data = mem.data.lock().unwrap().clone();
        let result = handler.start_bunker(
            vec!["wss://relay.example".into()],
            Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
            None,
        );
        assert!(
            matches!(result, Err(KeepMobileError::BunkerConfigChanged)),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), data, "a refused start writes");
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
    }

    // A named start on an old record that will not load, or that names a
    // malformed account, waits as the move does, writing nothing. One that
    // names another account reads as turned off.
    #[test]
    fn a_named_start_on_an_old_record_it_cannot_settle_waits() {
        for case in ["undecryptable", "malformed owner", "another owner"] {
            let mem = Arc::new(MemStorage::default());
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let mut legacy =
                write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
            match case {
                "undecryptable" => mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY),
                "malformed owner" => legacy.migrated_to = Some("not a group".into()),
                _ => legacy.migrated_to = Some(group_b()),
            }
            persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
            let node_group = install_node(&mobile);
            mem.hold(&[&node_group, &group_b()]);
            mem.set_active_share_key(Some(node_group.clone())).unwrap();
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            let read_only = handler.stored_bunker_enabled(&node_group);
            let data = mem.data.lock().unwrap().clone();
            let result = handler.start_bunker(
                vec!["wss://relay.example".into()],
                Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
                Some(node_group.clone()),
            );
            if case == "another owner" {
                assert!(!read_only.unwrap(), "{case}");
                assert!(
                    matches!(&result, Err(KeepMobileError::BunkerTurnedOff)),
                    "{case}: {result:?}"
                );
            } else {
                assert!(
                    matches!(
                        read_only,
                        Err(KeepMobileError::BunkerLegacyRecordUnreadable)
                    ),
                    "{case}"
                );
                assert!(
                    matches!(result, Err(KeepMobileError::BunkerLegacyRecordUnreadable)),
                    "{case}: {result:?}"
                );
            }
            assert_eq!(
                *mem.data.lock().unwrap(),
                data,
                "{case}: a refused start writes"
            );
        }
    }

    // A revoke or rotation that resolved an account switched away from
    // while it waited on the start lock stops nothing and writes nothing.
    #[test]
    fn a_revoke_for_an_account_switched_away_meanwhile_touches_nothing() {
        for call in ["revoke", "revoke all", "rotate"] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            let client = nostr_sdk::Keys::generate().public_key();
            let transport = seed_account(&mobile, GROUP, &client);
            let before = config_of(&storage, &group()).unwrap();
            let generation = *mobile.live_generation.borrow();
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            // After the account is first resolved, before the start lock.
            let switching = Arc::clone(&mem);
            *mem.on_quarantine_list.lock().unwrap() = Some(Box::new(move || {
                switching.set_active_share_key(Some(group_b())).unwrap();
            }));
            let result = match call {
                "revoke" => handler.revoke_client(client.to_hex(), None),
                "revoke all" => handler.revoke_all_clients(None),
                _ => handler.rotate_bunker_credentials(None),
            };
            assert!(
                matches!(result, Err(KeepMobileError::BunkerConfigChanged)),
                "{call}"
            );
            assert_eq!(*mobile.live_generation.borrow(), generation, "{call}");
            let after = config_of(&storage, &group()).unwrap();
            assert_eq!(after.connect_secret, before.connect_secret, "{call}");
            assert_eq!(after.transport_secret, Some(hex::encode(transport)));
            assert_eq!(grants_of(&storage, Some(&group())), vec![client.to_hex()]);
        }
    }

    // A revoke or rotation whose account a delete took away between the start
    // lock and its write writes nothing back for it, and drops no grant.
    #[test]
    fn a_revoke_for_an_account_deleted_before_its_write_writes_nothing() {
        for call in ["revoke", "revoke all", "rotate"] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            let client = nostr_sdk::Keys::generate().public_key();
            seed_account(&mobile, GROUP, &client);
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            let deleting = Arc::clone(&mem);
            let erasing = Arc::clone(&storage);
            *mem.on_load.lock().unwrap() = Some((
                bunker_key(),
                Box::new(move || {
                    deleting.hold(&[&group_b()]);
                    deleting.set_active_share_key(Some(group_b())).unwrap();
                    erasing.delete_share_by_key(bunker_key()).unwrap();
                }),
            ));
            let result = match call {
                "revoke" => handler.revoke_client(client.to_hex(), None),
                "revoke all" => handler.revoke_all_clients(None),
                _ => handler.rotate_bunker_credentials(None),
            };
            assert!(
                matches!(result, Err(KeepMobileError::BunkerConfigChanged)),
                "{call}"
            );
            assert!(mem.on_load.lock().unwrap().is_none(), "{call}");
            assert!(config_of(&storage, &group()).is_none(), "{call}");
            assert_eq!(
                grants_of(&storage, Some(&group())),
                vec![client.to_hex()],
                "{call}"
            );
        }
    }

    // A revoke and a rotation for the account still active work.
    #[test]
    fn a_revoke_for_the_active_account_still_works() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        let transport = seed_account(&mobile, GROUP, &client);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let before = config_of(&storage, &group()).unwrap();
        handler
            .revoke_client(client.to_hex(), Some(group()))
            .unwrap();
        let revoked = config_of(&storage, &group()).unwrap();
        assert!(revoked.authorized_clients.is_empty());
        assert_ne!(revoked.connect_secret, before.connect_secret);
        assert!(grants_of(&storage, Some(&group())).is_empty());
        handler.revoke_all_clients(None).unwrap();
        handler.rotate_bunker_credentials(None).unwrap();
        assert_ne!(
            config_of(&storage, &group()).unwrap().transport_secret,
            Some(hex::encode(transport))
        );
    }

    // A delete that cannot read the global relay config, whose grant scope
    // may name another account than the pointer, does not bind the old
    // record to the share deleted, and refuses with the record's error.
    #[test]
    fn a_delete_does_not_bind_the_old_record_while_its_scope_cannot_be_read() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        mem.corrupt(&crate::relay_config_key(None));

        assert!(matches!(
            mobile.delete_share_by_key(group()),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        assert!(mem.held().contains(&group()));
        let old = load_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY)
            .unwrap()
            .unwrap();
        assert_eq!(old.migrated_to, None);
    }

    // A delete whose write binding the old record to the share fails is
    // refused before anything is removed.
    #[test]
    fn a_delete_whose_binding_write_fails_removes_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, None);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::BUNKER_CONFIG_STORAGE_KEY.into());

        assert!(mobile.delete_share_by_key(group()).is_err());
        assert!(mem.held().contains(&group()));
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Found { value } if value == group()
        ));
        assert!(!erase_pending(&mem));
        let old = load_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY)
            .unwrap()
            .unwrap();
        assert_eq!(old.migrated_to, None);
        assert!(holds_secret(&mem, "c0ffee"));
    }

    // A delete records the erase before the share goes, so one cut short
    // once the share is removed still leaves an import after a restart to
    // start fresh. Once it finishes the mark goes, whether the share went or
    // stayed.
    #[test]
    fn a_delete_records_its_erase_before_the_share_goes() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        *mem.on_delete.lock().unwrap() = Some((group(), Box::new(|| panic!("the process exits"))));
        let cut_short = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mobile.delete_share_by_key(group())
        }));
        assert!(cut_short.is_err());
        assert!(!mem.held().contains(&group()));
        assert!(config_of(&storage, &group()).is_none());
        assert!(erase_pending(&mem));
        let restarted = KeepMobile::new(Arc::clone(&storage)).unwrap();
        restarted.erase_pending_before_import(&group()).unwrap();
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert!(!erase_pending(&mem));

        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        seed_account(&mobile, GROUP, &client);
        mobile.delete_share_by_key(group()).unwrap();
        assert!(config_of(&storage, &group()).is_none());
        assert!(!erase_pending(&mem), "unmarked once erased");

        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        seed_account(&mobile, GROUP, &client);
        *mem.fail_deletes_before.lock().unwrap() = Some(group());
        assert!(mobile.delete_share_by_key(group()).is_err());
        assert!(config_of(&storage, &group()).is_none());
        assert!(!erase_pending(&mem), "unmarked while still held");
    }

    // A keyed delete holds the share write lock an import checks and writes
    // under, so an import of the group cannot land between its check and
    // the removal.
    #[test]
    fn a_keyed_delete_holds_the_share_write_lock() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let write = Arc::clone(&mobile.share_write_lock);
        let held = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&held);
        *mem.on_quarantine_list.lock().unwrap() = Some(Box::new(move || {
            seen.store(write.try_lock().is_err(), Ordering::Release);
        }));
        mobile.delete_share_by_key(group()).unwrap();
        assert!(mem.on_quarantine_list.lock().unwrap().is_none());
        assert!(held.load(Ordering::Acquire));
    }

    // A delete whose erase mark cannot be written is refused, removing
    // nothing.
    #[test]
    fn a_delete_whose_erase_mark_fails_removes_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::BUNKER_ERASE_PENDING_KEY.into());
        assert!(mobile.delete_share_by_key(group()).is_err());
        assert!(mem.held().contains(&group()));
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Found { value } if value == group()
        ));
        assert!(config_of(&storage, &group()).is_some());
    }

    // A recorded account confirmed gone takes the old record with it, and
    // one whose presence cannot be read keeps it for later.
    #[test]
    fn a_recorded_account_since_deleted_takes_the_old_record_with_it() {
        for registry_fault in [false, true] {
            let mem = Arc::new(MemStorage::default());
            mem.hold(&[&group_b()]);
            mem.set_active_share_key(Some(group_b())).unwrap();
            let storage: Arc<dyn SecureStorage> = mem.clone();
            let client = nostr_sdk::Keys::generate().public_key();
            let mut legacy = write_legacy(&storage, &client, None);
            legacy.migrated_to = Some(group());
            persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
            let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
            if registry_fault {
                mem.registry_faults.store(1, Ordering::Release);
                with_bunker_config(&mobile, &group_b(), |_| Ok(())).unwrap();
                assert!(old_record_bytes(&mem).is_some(), "kept while unreadable");
                assert!(config_of(&storage, &group()).is_none());
            }
            assert!(mobile
                .get_bunker_config()
                .unwrap()
                .authorized_clients
                .is_empty());
            assert!(old_record_bytes(&mem).is_none(), "fault {registry_fault}");
            assert!(
                config_of(&storage, &group()).is_none(),
                "fault {registry_fault}"
            );
            assert!(config_of(&storage, &group_b()).is_none());
            assert_global_cleared(&storage);
        }
    }

    // A record that parses but names a malformed account to move to holds
    // every account back with its own error until it is discarded.
    #[test]
    fn a_record_naming_a_malformed_account_is_discarded() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        let mut legacy = write_legacy(&storage, &client, None);
        legacy.migrated_to = Some("not a group".into());
        persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());

        assert!(matches!(
            mobile.get_bunker_config(),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        BunkerHandler::new(Arc::clone(&mobile))
            .discard_unreadable_bunker_record(None, None)
            .unwrap();
        assert!(old_record_bytes(&mem).is_none());
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
    }

    // A share that may own an old record that will not load is not deleted,
    // since the record could reach the share left once it loads. A delete of
    // another account's share, and a discard of a lost one, go ahead.
    #[test]
    fn a_delete_waits_on_an_old_record_it_may_own_that_will_not_load() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert!(matches!(
            mobile.delete_share_by_key(group()),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        assert!(mem.held().contains(&group()));
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Found { value } if value == group()
        ));

        mem.hold(&[&group(), &group_b(), &"cd".repeat(32)]);
        mobile.delete_share_by_key("cd".repeat(32)).unwrap();
        assert!(old_record_bytes(&mem).is_some());

        mem.quarantine_share_by_key(group()).unwrap();
        assert!(matches!(
            mobile.discard_lost_share(group()).unwrap(),
            crate::QuarantineDiscard::Discarded { .. }
        ));
        assert!(old_record_bytes(&mem).is_none());
    }

    fn erase_pending(mem: &MemStorage) -> bool {
        mem.data
            .lock()
            .unwrap()
            .contains_key(crate::BUNKER_ERASE_PENDING_KEY)
    }

    // State written between the erase before a delete and the delete, by a
    // delete that cannot read the shares held afterwards, is recorded, and
    // the next bunker access, or an import of the group, erases it.
    #[test]
    fn an_erase_a_fault_held_back_is_finished_later() {
        for by_import in [false, true] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            mem.set_active_share_key(Some(group_b())).unwrap();
            let client = nostr_sdk::Keys::generate().public_key();
            seed_account(&mobile, GROUP, &client);
            let writing = Arc::clone(&mobile);
            let faulting = Arc::clone(&mem);
            *mem.before_delete.lock().unwrap() = Some((
                group(),
                Box::new(move || {
                    seed_account(&writing, GROUP, &client);
                    faulting.registry_faults.store(2, Ordering::Release);
                }),
            ));

            mobile.delete_share_by_key(group()).unwrap();
            assert!(
                config_of(&storage, &group()).is_some(),
                "import {by_import}"
            );
            assert!(erase_pending(&mem), "import {by_import}");
            assert_eq!(mem.registry_faults.load(Ordering::Acquire), 0);

            if by_import {
                mobile.erase_pending_before_import(&group()).unwrap();
            } else {
                mobile.get_bunker_config().unwrap();
            }
            assert!(
                config_of(&storage, &group()).is_none(),
                "import {by_import}"
            );
            assert!(grants_of(&storage, Some(&group())).is_empty());
            assert!(!erase_pending(&mem), "import {by_import}");
        }
    }

    // A listing made for a server a delete has since torn down writes and
    // lists nothing.
    #[test]
    fn a_listing_for_a_torn_down_server_writes_nothing() {
        let (_mem, storage, mobile) = mem_mobile();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let generation = *mobile.live_generation.borrow();
        mobile
            .live_generation
            .send_modify(|g| *g = g.wrapping_add(1));
        let client = nostr_sdk::Keys::generate().public_key();
        assert!(matches!(
            handler.list_client(&group(), generation, &client, Vec::new(), "app".into()),
            Err(KeepMobileError::BunkerNotRunning)
        ));
        assert!(config_of(&storage, &group())
            .is_none_or(|c| !c.authorized_clients.contains(&client.to_hex())));
        assert!(mobile.nostrconnect_listings.lock().unwrap().is_empty());
    }

    // An accept is refused while the active account is not the one the
    // running bunker serves, even with no account named.
    #[test]
    fn an_accept_while_another_account_is_active_is_refused() {
        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        let uri = nostrconnect_uri(&client, &[&client_url], "");
        mem.set_active_share_key(Some(group_b())).unwrap();

        assert!(matches!(
            starter.accept_nostrconnect(uri, None, None),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(mobile.nostrconnect_listings.lock().unwrap().is_empty());
        assert!(!engine_lists(&starter, &client));
        starter.stop_bunker();
    }

    // NIP-46: the first app to connect on the bunker URL's secret uses it
    // up. The stored secret and the URL given out change, another app is
    // refused the old secret, the app that used it keeps working, and a
    // restart serves the new secret, not the old one.
    #[test]
    fn a_secret_matched_connect_replaces_the_stored_secret_and_the_url() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, url) = mock_relay(&mobile);
        let (_, old_secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let serve = |starter: &BunkerHandler| {
            let serving = Arc::new(AtomicBool::new(true));
            let generation = *mobile.live_generation.borrow();
            let invalidated = mobile.live_generation.subscribe();
            let server = nostrconnect_server(&mobile, starter, &url, &prompts, &serving);
            let bunker = server.pubkey();
            let (tx, rx) = tokio::sync::oneshot::channel();
            starter
                .publish_server(
                    server.bunker_url(),
                    &server.handler(),
                    Arc::clone(&serving),
                    generation,
                    &group(),
                    tx,
                    None,
                    "",
                )
                .unwrap();
            starter.serve(server, rx, invalidated, serving);
            std::thread::sleep(Duration::from_millis(500));
            bunker
        };
        let url_secret = |starter: &BunkerHandler| {
            keep_nip46::parse_bunker_url(&starter.get_bunker_url().unwrap())
                .unwrap()
                .2
                .unwrap()
        };
        let connect = |bunker: PublicKey, keys: &nostr_sdk::Keys, id: &str, secret: &str| {
            let client = listening(&mobile, &url, keys, bunker);
            let params = serde_json::json!([bunker.to_hex(), secret]);
            let answer = mobile
                .runtime
                .block_on(ask_over_relay(&client, keys, bunker, id, "connect", params));
            mobile.runtime.block_on(client.shutdown());
            error_of(answer)
        };

        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let bunker = serve(&starter);
        assert_eq!(url_secret(&starter), old_secret.as_str());

        let first = nostr_sdk::Keys::generate();
        assert_eq!(connect(bunker, &first, "first", &old_secret), None);
        let (_, new_secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        assert_ne!(new_secret.as_str(), old_secret.as_str());
        assert_eq!(url_secret(&starter), new_secret.as_str());

        let second = nostr_sdk::Keys::generate();
        assert_eq!(
            connect(bunker, &second, "second-old", &old_secret).as_deref(),
            Some("Permission denied"),
            "another app is refused the used secret"
        );
        assert_eq!(
            connect(bunker, &first, "first-again", &old_secret),
            None,
            "the app that used it reconnects"
        );
        assert_eq!(prompts.load(Ordering::Acquire), 0, "nothing asked the user");

        // The platform lists the app on its secret-matched connect.
        set_listed(&mobile, vec![first.public_key().to_hex()]);
        starter.stop_serving();
        let reloaded = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        assert_eq!(
            reloaded.connect_secret.as_deref(),
            Some(new_secret.as_str())
        );
        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let bunker = serve(&restarter);
        assert_eq!(url_secret(&restarter), new_secret.as_str());
        assert_eq!(
            connect(bunker, &second, "second-restarted", &old_secret).as_deref(),
            Some("Permission denied"),
            "a restart does not bring the used secret back"
        );
        assert_eq!(
            connect(bunker, &first, "first-restarted", &old_secret),
            None,
            "the listed app reconnects after a restart"
        );
        assert_eq!(connect(bunker, &second, "second-new", &new_secret), None);
        restarter.stop_bunker();
    }

    fn test_engine(callbacks: Option<Arc<dyn ServerCallbacks>>) -> SignerHandler {
        let mut keyring = keep_core::keyring::Keyring::new();
        let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
        keyring
            .load_key(
                *keypair.public_bytes(),
                *keypair.secret_bytes(),
                keep_core::keys::KeyType::Nostr,
                "test".into(),
            )
            .unwrap();
        SignerHandler::new(
            Arc::new(tokio::sync::Mutex::new(keyring)),
            Arc::new(tokio::sync::Mutex::new(keep_nip46::PermissionManager::new())),
            Arc::new(tokio::sync::Mutex::new(keep_nip46::AuditLog::new(100))),
            callbacks,
        )
    }

    /// Makes `bridge` the account's published engine, as a start does, so
    /// its writes are not refused as a superseded engine's.
    fn make_live(bridge: &CallbackBridge) {
        *bridge.mobile.live_bunker.lock().unwrap() = Some(LiveBunker {
            handler: std::sync::Weak::new(),
            serving: Arc::clone(&bridge.serving),
            generation: bridge.generation,
            group: bridge.group.clone(),
            stop: Arc::new(tokio::sync::Notify::new()),
            grants_read: true,
            told_grants_unread: false,
        });
    }

    fn bridge(mobile: &Arc<KeepMobile>) -> CallbackBridge {
        CallbackBridge {
            group: group(),
            callbacks: Arc::new(ApprovesAndCounts(Arc::new(AtomicUsize::new(0)))),
            mobile: Arc::clone(mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: String::new(),
            serving: Arc::new(AtomicBool::new(true)),
        }
    }

    fn scoped_bridge(mobile: &Arc<KeepMobile>) -> CallbackBridge {
        CallbackBridge {
            grant_scope: test_scope(mobile),
            ..bridge(mobile)
        }
    }

    /// A live engine on `bridge` and the account's stored secret, with the
    /// count of the renewals it announced, and that secret.
    fn pairing_engine(bridge: CallbackBridge) -> (SignerHandler, Arc<AtomicUsize>, String) {
        make_live(&bridge);
        let (_, secret) = load_or_create_bunker_keys(&bridge.mobile, &group()).unwrap();
        let announced = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&announced);
        let engine = test_engine(Some(Arc::new(bridge) as Arc<dyn ServerCallbacks>))
            .with_expected_secret(secret.to_string())
            .with_secret_renewed(move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
            });
        (engine, announced, secret.to_string())
    }

    /// A connect of `client` on `secret` is refused with a plain error, and
    /// leaves nothing behind: the secret unspent in memory and on disk, no
    /// app in the table and no renewal announced.
    fn assert_refused_leaving_nothing(
        mobile: &KeepMobile,
        storage: &Arc<dyn SecureStorage>,
        (engine, announced, secret): &(SignerHandler, Arc<AtomicUsize>, String),
        client: PublicKey,
    ) {
        assert!(matches!(
            connect_on(mobile, engine, client, secret),
            Err(keep_core::error::KeepError::PermissionDenied(_))
                | Err(keep_core::error::KeepError::CapacityExceeded(_))
        ));
        assert_eq!(engine.connect_secret().unwrap().as_str(), secret);
        assert_eq!(
            stored_config(storage).connect_secret.as_deref(),
            Some(secret.as_str())
        );
        assert!(mobile
            .runtime
            .block_on(engine.list_clients())
            .iter()
            .all(|app| app.pubkey != client));
        assert_eq!(announced.load(Ordering::SeqCst), 0);
    }

    /// Whether a start now would serve `client`'s grant.
    fn served_after_restart(mobile: &Arc<KeepMobile>, client: &PublicKey) -> bool {
        BunkerHandler::new(Arc::clone(mobile))
            .grants_to_restore(&group(), &test_scope(mobile))
            .unwrap()
            .iter()
            .any(|grant| grant.pubkey == *client)
    }

    /// After a restart the client pairs on the secret it was refused on.
    fn pairs_after_restart(
        mobile: &Arc<KeepMobile>,
        storage: &Arc<dyn SecureStorage>,
        client: PublicKey,
        secret: &str,
    ) {
        assert!(!served_after_restart(mobile, &client));
        let (engine, _, stored) = pairing_engine(scoped_bridge(mobile));
        assert_eq!(stored, secret);
        assert_eq!(
            connect_on(mobile, &engine, client, secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert!(stored_config(storage)
            .authorized_clients
            .contains(&client.to_hex()));
        assert!(served_after_restart(mobile, &client));
    }

    // A pairing whose grant write fails is refused with the secret unspent,
    // and after a restart the client pairs on the same URL.
    #[test]
    fn a_pairing_whose_grant_write_fails_spends_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let paired = pairing_engine(CallbackBridge {
            callbacks: Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            ..scoped_bridge(&mobile)
        });
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.fail_next_writes_to.lock().unwrap() =
            Some((crate::relay_config_key(Some(&group())), 1));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(logs.0.lock().unwrap().is_empty());
        assert!(stored_grant(&storage, &client).is_none());
        assert!(!stored_config(&storage)
            .authorized_clients
            .contains(&client.to_hex()));
        pairs_after_restart(&mobile, &storage, client, &paired.2);
    }

    // A pairing whose secret and listing write fails after its grant was
    // written is refused with the secret unspent and the client unlisted,
    // so no start serves the grant left behind, and after a restart the
    // client pairs on the same URL.
    #[test]
    fn a_pairing_whose_secret_write_fails_spends_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        let paired = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 2));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(!stored_config(&storage)
            .authorized_clients
            .contains(&client.to_hex()));
        pairs_after_restart(&mobile, &storage, client, &paired.2);
    }

    // The grant a refused pairing left on disk is not restored once the
    // platform lists that client: a save that lists a client drops any grant
    // stored for it.
    #[test]
    fn a_refused_pairings_grant_is_not_restored_once_its_client_is_listed() {
        let (mem, storage, mobile) = mem_mobile();
        let paired = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 2));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(stored_grant(&storage, &client).is_some());
        save_listed(&mobile, &[client]);
        assert!(stored_grant(&storage, &client).is_none());
        assert!(!served_after_restart(&mobile, &client));
    }

    // A save without a revision may not take off a client the stored list
    // holds, so an older list cannot drop a client a pairing just listed.
    #[test]
    fn a_save_without_a_revision_does_not_unlist_a_paired_client() {
        let (_mem, storage, mobile) = mem_mobile();
        let other = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[other]);
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        connect_on(&mobile, &engine, client, &secret).unwrap();
        assert!(matches!(
            mobile.save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: vec![other.to_hex()],
                revision: None,
                account: None,
            }),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(stored_config(&storage)
            .authorized_clients
            .contains(&client.to_hex()));
        let added = nostr_sdk::Keys::generate().public_key();
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: vec![other.to_hex(), client.to_hex(), added.to_hex()],
                revision: None,
                account: None,
            })
            .unwrap();
        assert_eq!(stored_config(&storage).authorized_clients.len(), 3);
    }

    // A grant write that lands but reports failure refuses the pairing with
    // the secret unspent, and no start serves the grant it left, since the
    // client is not listed.
    #[test]
    fn a_pairing_whose_grant_write_lands_but_fails_spends_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        let paired = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.lands_then_fails.lock().unwrap() = Some((crate::relay_config_key(Some(&group())), 1));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(stored_grant(&storage, &client).is_some());
        pairs_after_restart(&mobile, &storage, client, &paired.2);
    }

    // A record write that lands but reports failure is written again, and the
    // pairing commits on the write that reports success: the connect
    // succeeds, a restart serves the grant, and the used secret pairs nobody
    // else.
    #[test]
    fn a_pairing_whose_record_write_lands_but_fails_stands() {
        let (mem, storage, mobile) = mem_mobile();
        let (engine, announced, secret) = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.lands_then_fails.lock().unwrap() = Some((bunker_key(), 1));
        assert_eq!(
            connect_on(&mobile, &engine, client, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert_eq!(announced.load(Ordering::SeqCst), 1);
        let stored = stored_config(&storage);
        assert_eq!(
            stored.connect_secret.as_deref(),
            Some(engine.connect_secret().unwrap().as_str())
        );
        assert!(served_after_restart(&mobile, &client));
        let (restarted, _, _) = pairing_engine(scoped_bridge(&mobile));
        assert!(connect_on(
            &mobile,
            &restarted,
            nostr_sdk::Keys::generate().public_key(),
            &secret
        )
        .is_err());
    }

    /// A restart of the process on `storage`, once `mem` dropped what it
    /// did not keep.
    fn restarted(mem: &MemStorage, storage: &Arc<dyn SecureStorage>) -> Arc<KeepMobile> {
        mem.restart();
        Arc::new(KeepMobile::new(Arc::clone(storage)).unwrap())
    }

    // A record write this process reads back but that is not kept is written
    // again, and the pairing commits only on a write that reports success,
    // so after a restart the used secret is not live again.
    #[test]
    fn a_pairing_whose_record_write_is_not_kept_commits_on_the_retry() {
        let (mem, storage, mobile) = mem_mobile();
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.fails_until_restart.lock().unwrap() = Some((bunker_key(), 1));
        connect_on(&mobile, &engine, client, &secret).unwrap();

        let mobile = restarted(&mem, &storage);
        assert!(served_after_restart(&mobile, &client));
        let (engine, _, stored) = pairing_engine(scoped_bridge(&mobile));
        assert_ne!(stored, secret);
        assert!(connect_on(
            &mobile,
            &engine,
            nostr_sdk::Keys::generate().public_key(),
            &secret
        )
        .is_err());
    }

    // A pairing whose record writes are never kept is refused, and the record
    // this process reads is the one from before it, so the engine and storage
    // agree: a stop and start here does not serve the client, a later pairing
    // here works, and after a restart only what was reported paired is.
    #[test]
    fn a_pairing_whose_record_writes_are_never_kept_is_refused() {
        let (mem, storage, mobile) = mem_mobile();
        let paired = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.fails_until_restart.lock().unwrap() = Some((bunker_key(), usize::MAX));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(!stored_config(&storage)
            .authorized_clients
            .contains(&client.to_hex()));
        assert!(!served_after_restart(&mobile, &client));

        *mem.fails_until_restart.lock().unwrap() = None;
        let later = nostr_sdk::Keys::generate().public_key();
        connect_on(&mobile, &paired.0, later, &paired.2).unwrap();
        assert!(served_after_restart(&mobile, &later));

        let mobile = restarted(&mem, &storage);
        assert!(served_after_restart(&mobile, &later));
        assert!(!served_after_restart(&mobile, &client));
        let (engine, _, stored) = pairing_engine(scoped_bridge(&mobile));
        assert_ne!(stored, paired.2);
        assert!(connect_on(&mobile, &engine, client, &paired.2).is_err());
    }

    // A failed write unlisting a listed client for its pairing may have
    // landed, so the platform is told the client may have been taken off.
    #[test]
    fn a_failed_unlisting_write_is_reported_to_the_platform() {
        let (mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let paired = pairing_engine(CallbackBridge {
            callbacks: Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            ..scoped_bridge(&mobile)
        });
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 1));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(logged(&logs, UNLISTED_BY_UNFINISHED_PAIRING));
    }

    // A rollback left unfinished here is retried by the next sweep even once
    // its mark is gone, so the failed accept's listing and grant go.
    #[test]
    fn an_unfinished_rollback_whose_mark_is_gone_is_retried() {
        let (_mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        mobile
            .persist_bunker_permissions_locked(&group(), vec![remembered(&client)], "")
            .unwrap();
        mobile.nostrconnect_listings.lock().unwrap().insert(
            (group(), client),
            NostrconnectListing {
                id: 9,
                state: ListingState::Unfinished,
            },
        );
        BunkerHandler::new(Arc::clone(&mobile))
            .finish_unsettled(&group(), None)
            .unwrap();
        assert!(!is_listed(&storage, &client));
        assert!(stored_grant(&storage, &client).is_none());
        assert!(mobile.nostrconnect_listings.lock().unwrap().is_empty());
    }

    // A start that could not read the grants tells the platform once that it
    // refuses pairings, however many it refuses.
    #[test]
    fn a_start_that_could_not_read_the_grants_says_so_once() {
        let (_mem, storage, mobile) = mem_mobile();
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let paired = pairing_engine(CallbackBridge {
            callbacks: Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            ..scoped_bridge(&mobile)
        });
        mobile
            .live_bunker
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .grants_read = false;
        for _ in 0..3 {
            assert_refused_leaving_nothing(
                &mobile,
                &storage,
                &paired,
                nostr_sdk::Keys::generate().public_key(),
            );
        }
        assert!(logged(&logs, PAIRING_REFUSED_GRANTS_UNREAD));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            logs.0
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.action == PAIRING_REFUSED_GRANTS_UNREAD)
                .count(),
            1
        );
    }

    // An accept whose write clearing its unsettled mark lands but reports
    // failure is rolled back all the same: unlisted, its grant dropped, and
    // nothing restored.
    #[test]
    fn an_accept_whose_settling_write_lands_but_fails_is_rolled_back() {
        let mem = Arc::new(MemStorage::default());
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let (_client_relay, client_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.lands_then_fails.lock().unwrap() = Some((bunker_key(), 2));
        let result =
            starter.accept_nostrconnect(nostrconnect_uri(&client, &[&client_url], ""), None, None);
        assert!(result.is_err(), "{result:?}");
        assert!(stored_config(&storage).unsettled_nostrconnect.is_empty());
        assert!(!is_listed(&storage, &client));
        assert!(stored_grant(&storage, &client).is_none());
        stop_and_wait(&starter, &running);
        assert!(!served_after_restart(&mobile, &client));
    }

    // An accept that newly lists a client drops a grant stored for it, as a
    // refused pairing leaves, so that grant cannot pass for the accept's.
    #[test]
    fn listing_an_accepted_client_drops_a_grant_left_for_it() {
        let (mem, storage, mobile) = mem_mobile();
        let paired = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 2));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(stored_grant(&storage, &client).is_some());
        BunkerHandler::new(Arc::clone(&mobile))
            .list_client(
                &group(),
                *mobile.live_generation.borrow(),
                &client,
                Vec::new(),
                "app".into(),
            )
            .unwrap();
        assert!(stored_grant(&storage, &client).is_none());
    }

    // A pairing while a revoke of every client is unfinished stands when its
    // grants hold only the connecting client's, and the revoke is settled.
    #[test]
    fn a_pairing_settles_a_revoke_of_every_client_its_grants_honor() {
        let (_mem, storage, mobile) = mem_mobile();
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        with_bunker_config(&mobile, &group(), |stored| {
            stored.pending_revoke_all = true;
            persist_bunker_config(&storage, &bunker_key(), stored)
        })
        .unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        connect_on(&mobile, &engine, client, &secret).unwrap();
        assert!(!stored_config(&storage).pending_revoke_all);
        assert!(served_after_restart(&mobile, &client));
    }

    fn logged(logs: &RecordsLogs, action: &str) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if logs.0.lock().unwrap().iter().any(|e| e.action == action) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    // The platform is told when a pairing is refused because the start
    // could not read the grants, and when a listed client is left unlisted
    // by a pairing that did not finish.
    #[test]
    fn the_platform_is_told_of_pairings_it_would_not_see_otherwise() {
        let (_mem, storage, mobile) = mem_mobile();
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let paired = pairing_engine(CallbackBridge {
            callbacks: Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            ..scoped_bridge(&mobile)
        });
        mobile
            .live_bunker
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .grants_read = false;
        assert_refused_leaving_nothing(
            &mobile,
            &storage,
            &paired,
            nostr_sdk::Keys::generate().public_key(),
        );
        assert!(logged(&logs, PAIRING_REFUSED_GRANTS_UNREAD));

        let (mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let paired = pairing_engine(CallbackBridge {
            callbacks: Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            ..scoped_bridge(&mobile)
        });
        *mem.fail_next_writes_to.lock().unwrap() =
            Some((crate::relay_config_key(Some(&group())), 1));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(logged(&logs, UNLISTED_BY_UNFINISHED_PAIRING));
        assert!(logs
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.app == client.to_hex()));
    }

    // A client already listed whose grant write fails is left unlisted,
    // since that write may have landed, so no start serves its grant while
    // the secret is unspent, and after a restart it pairs on the same URL.
    #[test]
    fn a_listed_client_whose_grant_write_fails_is_left_unlisted() {
        let (mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let paired = pairing_engine(scoped_bridge(&mobile));
        *mem.fail_next_writes_to.lock().unwrap() =
            Some((crate::relay_config_key(Some(&group())), 1));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(!stored_config(&storage)
            .authorized_clients
            .contains(&client.to_hex()));
        pairs_after_restart(&mobile, &storage, client, &paired.2);
    }

    // A client already listed that pairs on the secret, cut short after its
    // grant is written, is left unlisted, so a start never serves that grant
    // while the secret is unspent.
    #[test]
    fn a_listed_client_cut_short_after_its_grant_is_not_served() {
        let (mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        let paired = pairing_engine(scoped_bridge(&mobile));
        let failing = Arc::clone(&mem);
        *mem.on_load.lock().unwrap() = Some((
            crate::relay_config_key(Some(&group())),
            Box::new(move || {
                *failing.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 2));
            }),
        ));
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        assert!(stored_grant(&storage, &client).is_some());
        pairs_after_restart(&mobile, &storage, client, &paired.2);
    }

    // A list filled between the engine's read of it and the commit refuses
    // the pairing, with the secret unspent.
    #[test]
    fn a_list_filled_before_the_commit_refuses_the_pairing() {
        let (mem, storage, mobile) = mem_mobile();
        let paired = pairing_engine(scoped_bridge(&mobile));
        let full: Vec<String> = (0..keep_nip46::PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| nostr_sdk::Keys::generate().public_key().to_hex())
            .collect();
        let (filling, written) = (Arc::clone(&mem), Arc::clone(&storage));
        *mem.on_load.lock().unwrap() = Some((
            bunker_key(),
            Box::new(move || {
                let fill = Arc::clone(&written);
                let full = full.clone();
                *filling.on_load.lock().unwrap() = Some((
                    bunker_key(),
                    Box::new(move || {
                        let mut stored = load_bunker_config(&fill, &bunker_key()).unwrap().unwrap();
                        stored.authorized_clients = full;
                        persist_bunker_config(&fill, &bunker_key(), &stored).unwrap();
                    }),
                ));
            }),
        ));
        let client = nostr_sdk::Keys::generate().public_key();
        assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
        let stored = stored_config(&storage);
        assert_eq!(
            stored.authorized_clients.len(),
            keep_nip46::PermissionManager::MAX_CONNECTED_APPS
        );
        assert!(stored_grant(&storage, &client).is_none());
    }

    // A publish of another engine that races a pairing sees all of it, the
    // grant, listing and spent secret, or none of it.
    #[test]
    fn a_publish_racing_a_pairing_sees_all_of_it_or_none() {
        let (mem, storage, mobile) = mem_mobile();
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        let publisher = Arc::new(Mutex::new(None));
        let (publishing, started) = (Arc::clone(&mobile), Arc::clone(&publisher));
        let original = secret.clone();
        *mem.on_write.lock().unwrap() = Some(Box::new(move || {
            let mut started = started.lock().unwrap();
            if started.is_some() {
                return;
            }
            let (mobile, original) = (Arc::clone(&publishing), original.clone());
            *started = Some(std::thread::spawn(move || {
                let starter = BunkerHandler::new(Arc::clone(&mobile));
                let other = Arc::new(test_engine(None).with_expected_secret(original));
                let (tx, _rx) = tokio::sync::oneshot::channel();
                let grants = starter
                    .publish_server(
                        "bunker://url".into(),
                        &other,
                        Arc::new(AtomicBool::new(true)),
                        *mobile.live_generation.borrow(),
                        &group(),
                        tx,
                        None,
                        &test_scope(&mobile),
                    )
                    .unwrap();
                (
                    grants.iter().any(|grant| grant.pubkey == client),
                    other.connect_secret().unwrap().to_string(),
                )
            }));
            drop(started);
            // Time for the publish to reach the config locks the commit holds.
            std::thread::sleep(Duration::from_millis(200));
        }));
        connect_on(&mobile, &engine, client, &secret).unwrap();
        *mem.on_write.lock().unwrap() = None;
        let (granted, adopted) = publisher
            .lock()
            .unwrap()
            .take()
            .expect("the commit wrote")
            .join()
            .unwrap();
        let stored = stored_config(&storage);
        assert!(stored.authorized_clients.contains(&client.to_hex()));
        assert!(granted, "the publish ran between the pairing's writes");
        assert_eq!(adopted, engine.connect_secret().unwrap().as_str());
        assert_ne!(adopted, secret);
    }

    // A list holding one key twice does not grow past the cap when a
    // client pairs on the secret, and a save keeps one entry per key.
    #[test]
    fn a_list_of_repeated_keys_does_not_grow_past_the_cap() {
        let (_mem, storage, mobile) = mem_mobile();
        let max = keep_nip46::PermissionManager::MAX_CONNECTED_APPS;
        let mut listed: Vec<String> = (0..max - 1)
            .map(|_| nostr_sdk::Keys::generate().public_key().to_hex())
            .collect();
        listed.push(listed[0].clone());
        let mut stored = load_or_create_bunker_keys(&mobile, &group())
            .map(|_| stored_config(&storage))
            .unwrap();
        stored.authorized_clients = listed.clone();
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        connect_on(&mobile, &engine, client, &secret).unwrap();
        let stored = stored_config(&storage);
        assert_eq!(stored.authorized_clients.len(), max);
        assert!(stored.authorized_clients.contains(&client.to_hex()));

        let mut resaved = listed.clone();
        resaved.push(client.to_hex());
        mobile
            .save_bunker_config(crate::BunkerConfigInfo {
                enabled: true,
                authorized_clients: resaved,
                revision: read_revision(&mobile),
                account: None,
            })
            .unwrap();
        assert_eq!(stored_config(&storage).authorized_clients.len(), max);
    }

    // A pairing takes over the listing an abandoned accept left, so the
    // cleanup that accept still owes leaves the pairing alone.
    #[test]
    fn a_pairing_takes_over_an_abandoned_accepts_listing() {
        let (_mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        with_bunker_config(&mobile, &group(), |stored| {
            stored.unsettled_nostrconnect.push(client.to_hex());
            stored
                .nostrconnect_relays
                .insert(client.to_hex(), vec!["wss://relay.example".into()]);
            persist_bunker_config(&storage, &bunker_key(), stored)
        })
        .unwrap();
        mobile.nostrconnect_listings.lock().unwrap().insert(
            (group(), client),
            NostrconnectListing {
                id: 7,
                state: ListingState::Unfinished,
            },
        );
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        assert_eq!(
            connect_on(&mobile, &engine, client, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        let stored = stored_config(&storage);
        assert!(stored.unsettled_nostrconnect.is_empty());
        assert!(stored.nostrconnect_relays.is_empty());
        assert!(mobile.nostrconnect_listings.lock().unwrap().is_empty());

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        handler.finish_unsettled(&group(), None).unwrap();
        finish_rollback(&mobile, &group(), &test_engine(None), &client, 7);
        assert!(stored_config(&storage)
            .authorized_clients
            .contains(&client.to_hex()));
        assert!(stored_grant(&storage, &client).is_some());
        assert!(served_after_restart(&mobile, &client));
    }

    // A pairing of a client whose accept, or its rollback, is still in
    // flight here is refused, and nothing is spent.
    #[test]
    fn a_pairing_during_an_accept_of_the_client_is_refused() {
        for state in [ListingState::Accepting, ListingState::RollingBack] {
            let (_mem, storage, mobile) = mem_mobile();
            let client = nostr_sdk::Keys::generate().public_key();
            mobile
                .nostrconnect_listings
                .lock()
                .unwrap()
                .insert((group(), client), NostrconnectListing { id: 3, state });
            let paired = pairing_engine(scoped_bridge(&mobile));
            assert_refused_leaving_nothing(&mobile, &storage, &paired, client);
            assert!(stored_grant(&storage, &client).is_none());
        }
    }

    // A pairing clears only its own client's revoke mark, and a pending
    // revoke of another client survives it.
    #[test]
    fn a_pairing_leaves_another_clients_revoke_mark() {
        let (_mem, storage, mobile) = mem_mobile();
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        let (engine, _, secret) = pairing_engine(scoped_bridge(&mobile));
        with_bunker_config(&mobile, &group(), |stored| {
            stored.pending_revokes = vec![x.to_hex(), y.to_hex()];
            persist_bunker_config(&storage, &bunker_key(), stored)
        })
        .unwrap();
        connect_on(&mobile, &engine, x, &secret).unwrap();
        assert_eq!(stored_config(&storage).pending_revokes, vec![y.to_hex()]);
        assert!(served_after_restart(&mobile, &x));
    }

    // While a revoke of every client is unfinished, a pairing whose grants
    // hold another client's is refused, and the revoke stays pending.
    #[test]
    fn a_pairing_while_every_client_is_revoked_keeps_the_revoke() {
        let [x, z] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        let (_mem, storage, mobile) = mem_mobile();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let bridge = scoped_bridge(&mobile);
        make_live(&bridge);
        with_bunker_config(&mobile, &group(), |stored| {
            stored.pending_revoke_all = true;
            persist_bunker_config(&storage, &bunker_key(), stored)
        })
        .unwrap();
        assert_eq!(
            ServerCallbacks::commit_pairing(
                &bridge,
                &x,
                &secret,
                "fresh",
                vec![remembered(&z), remembered(&x)]
            ),
            PairingCommit::Refused
        );
        let stored = stored_config(&storage);
        assert!(stored.pending_revoke_all);
        assert_eq!(stored.connect_secret.as_deref(), Some(secret.as_str()));
        assert!(stored_grant(&storage, &z).is_none());
    }

    // A rollback whose write fails once is tried again, so a failed accept
    // leaves no listing behind.
    #[test]
    fn a_rollback_whose_write_fails_once_still_unlists_the_client() {
        let (mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);
        with_bunker_config(&mobile, &group(), |stored| {
            stored.unsettled_nostrconnect.push(client.to_hex());
            persist_bunker_config(&storage, &bunker_key(), stored)
        })
        .unwrap();
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 1));
        roll_back_listing(&mobile, &group(), &client).unwrap();
        let stored = stored_config(&storage);
        assert!(stored.authorized_clients.is_empty());
        assert!(stored.unsettled_nostrconnect.is_empty());
    }

    /// A server built for `starter` on the account's stored keys, with its
    /// `serving` flag, not yet published.
    fn built_server(
        mobile: &Arc<KeepMobile>,
        starter: &BunkerHandler,
        url: &str,
        prompts: &Arc<AtomicUsize>,
    ) -> (Server, Arc<AtomicBool>) {
        let serving = Arc::new(AtomicBool::new(true));
        let server = nostrconnect_server(mobile, starter, url, prompts, &serving);
        (server, serving)
    }

    /// Publishes `server` with its bunker URL, as a start does, and runs it.
    fn publish_and_serve(
        mobile: &Arc<KeepMobile>,
        starter: &BunkerHandler,
        (server, serving): (Server, Arc<AtomicBool>),
    ) -> (Arc<SignerHandler>, tokio::task::JoinHandle<()>) {
        let generation = *mobile.live_generation.borrow();
        let invalidated = mobile.live_generation.subscribe();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let engine = server.handler();
        let grants = starter
            .publish_server(
                server.bunker_url(),
                &engine,
                Arc::clone(&serving),
                generation,
                &group(),
                tx,
                None,
                &test_scope(mobile),
            )
            .unwrap();
        mobile
            .runtime
            .block_on(engine.replace_restored_grants(&grants));
        let running = starter.serve(server, rx, invalidated, serving);
        std::thread::sleep(Duration::from_millis(300));
        (engine, running)
    }

    fn connect_on(
        mobile: &KeepMobile,
        engine: &SignerHandler,
        client: PublicKey,
        secret: &str,
    ) -> keep_nip46::error::Result<keep_nip46::types::ConnectAuthorization> {
        mobile
            .runtime
            .block_on(engine.handle_connect(client, None, Some(secret.into()), None))
    }

    // Once a later start publishes its engine on the account, the engine it
    // replaced writes no grants: its snapshot does not replace the paired
    // grant the new engine saved, which a restart then restores.
    #[test]
    fn a_superseded_engine_does_not_overwrite_the_live_engines_grants() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let secret = a_engine.connect_secret().unwrap();
        connect_on(&mobile, &a_engine, x, &secret).unwrap();
        save_listed(&mobile, &[x, y]);

        let (b_engine, b_running) =
            publish_and_serve(&mobile, &b, built_server(&mobile, &b, &url, &prompts));
        let secret = b_engine.connect_secret().unwrap();
        assert_eq!(
            connect_on(&mobile, &b_engine, y, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert!(stored_grant(&storage, &y).is_some());
        mobile
            .runtime
            .block_on(a_engine.update_client_permissions(&x, Permission::GET_PUBLIC_KEY));
        assert!(
            stored_grant(&storage, &y).is_some(),
            "the superseded engine's snapshot replaced the live one's"
        );
        stop_and_wait(&a, &a_running);
        stop_and_wait(&b, &b_running);

        let restarter = BunkerHandler::new(Arc::clone(&mobile));
        let (_, running) = serve_for_nostrconnect(&mobile, &restarter, &url, None, &prompts);
        let engine = restarter.live_handler(&group()).unwrap();
        assert!(mobile
            .runtime
            .block_on(engine.list_clients())
            .iter()
            .any(|app| app.pubkey == y));
        stop_and_wait(&restarter, &running);
    }

    // The engine a later start replaced cannot spend the stored secret, so
    // the URL the live engine gives out still admits.
    #[test]
    fn a_superseded_engine_cannot_spend_the_secret() {
        let (_mem, _storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let (b_engine, b_running) =
            publish_and_serve(&mobile, &b, built_server(&mobile, &b, &url, &prompts));
        let stored = a_engine.connect_secret().unwrap();
        assert!(connect_on(
            &mobile,
            &a_engine,
            nostr_sdk::Keys::generate().public_key(),
            &stored
        )
        .is_err());
        let advertised = keep_nip46::parse_bunker_url(&b.get_bunker_url().unwrap())
            .unwrap()
            .2
            .unwrap();
        assert_eq!(
            connect_on(
                &mobile,
                &b_engine,
                nostr_sdk::Keys::generate().public_key(),
                &advertised
            )
            .unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        stop_and_wait(&a, &a_running);
        stop_and_wait(&b, &b_running);
    }

    // An engine built before another spent the stored secret takes the
    // secret that replaced it when it is published, so its URL admits.
    #[test]
    fn an_engine_published_after_the_secret_was_spent_gives_out_the_current_one() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let b_server = built_server(&mobile, &b, &url, &prompts);
        let spent = a_engine.connect_secret().unwrap();
        connect_on(
            &mobile,
            &a_engine,
            nostr_sdk::Keys::generate().public_key(),
            &spent,
        )
        .unwrap();
        let (b_engine, b_running) = publish_and_serve(&mobile, &b, b_server);
        let current = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap()
            .connect_secret
            .unwrap();
        assert_ne!(current, *spent);
        let advertised = keep_nip46::parse_bunker_url(&b.get_bunker_url().unwrap())
            .unwrap()
            .2
            .unwrap();
        assert_eq!(advertised, current);
        assert_eq!(
            connect_on(
                &mobile,
                &b_engine,
                nostr_sdk::Keys::generate().public_key(),
                &advertised
            )
            .unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        stop_and_wait(&a, &a_running);
        stop_and_wait(&b, &b_running);
    }

    // A later start through another handler stops the server it replaces,
    // which then answers no more requests on the account's transport key.
    #[test]
    fn a_start_through_another_handler_stops_the_server_it_replaces() {
        let (_mem, _storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (_, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        assert!(!a_running.is_finished());
        let (_, b_running) =
            publish_and_serve(&mobile, &b, built_server(&mobile, &b, &url, &prompts));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !a_running.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            a_running.is_finished(),
            "the replaced server still runs on the transport key"
        );
        assert_eq!(a.status.load(Ordering::Acquire), STATUS_STOPPED);
        assert!(!b_running.is_finished());
        stop_and_wait(&b, &b_running);
    }

    // A grant the replaced engine saved after the later start read the
    // stored grants is served by the new engine, which readmits its client
    // and keeps it through its own next write.
    #[test]
    fn a_grant_saved_after_a_start_read_the_grants_is_carried_over() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        save_listed(&mobile, &[x, y]);
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let b_built = built_server(&mobile, &b, &url, &prompts);
        let x_secret = a_engine.connect_secret().unwrap();
        assert_eq!(
            connect_on(&mobile, &a_engine, x, &x_secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert!(stored_grant(&storage, &x).is_some());

        let (b_engine, b_running) = publish_and_serve(&mobile, &b, b_built);
        assert_eq!(
            connect_on(&mobile, &b_engine, x, &x_secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::Readmitted
        );
        let secret = b_engine.connect_secret().unwrap();
        assert_eq!(
            connect_on(&mobile, &b_engine, y, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert!(stored_grant(&storage, &y).is_some());
        assert!(
            stored_grant(&storage, &x).is_some(),
            "the new engine's write dropped the grant the replaced one saved"
        );
        stop_and_wait(&a, &a_running);
        stop_and_wait(&b, &b_running);
    }

    // A grant write whose revoke marks cannot then be cleared is reported
    // as not saved only when a mark left names a client it saved, or every
    // client, since only then does the next start drop a grant it wrote.
    #[test]
    fn a_grant_write_is_not_saved_only_when_a_mark_left_covers_it() {
        let (mem, storage, mobile) = mem_mobile();
        load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let bridge = CallbackBridge {
            grant_scope: test_scope(&mobile),
            ..bridge(&mobile)
        };
        make_live(&bridge);
        let [client, other, elsewhere] = [(); 3].map(|()| nostr_sdk::Keys::generate().public_key());
        let mark = |revokes: Vec<String>, all: bool| {
            *mem.fail_writes_to.lock().unwrap() = None;
            let mut stored = load_bunker_config(&storage, &bunker_key())
                .unwrap()
                .unwrap();
            stored.pending_revokes = revokes;
            stored.pending_revoke_all = all;
            persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();
            *mem.fail_writes_to.lock().unwrap() = Some(bunker_key());
        };
        let write = || {
            ServerCallbacks::persist_permissions(
                &bridge,
                vec![remembered(&client), remembered(&other)],
            )
        };
        mark(Vec::new(), false);
        assert!(write(), "a write with no mark to clear is saved");
        mark(vec![elsewhere.to_hex()], false);
        assert!(write(), "a mark of a client it did not save drops nothing");
        mark(vec![other.to_hex()], false);
        assert!(!write(), "a mark of a client it saved drops that grant");
        mark(Vec::new(), true);
        assert!(!write(), "a revoke of every client drops them all");
    }

    // An engine replaced between its grant write and clearing the revoke
    // marks leaves them, which drop those grants, so the write is reported
    // as not saved.
    #[test]
    fn a_grant_write_superseded_before_its_marks_clear_is_not_saved() {
        let (mem, storage, mobile) = mem_mobile();
        load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let bridge = CallbackBridge {
            grant_scope: test_scope(&mobile),
            ..bridge(&mobile)
        };
        make_live(&bridge);
        let client = nostr_sdk::Keys::generate().public_key();
        let mut stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        stored.pending_revokes.push(client.to_hex());
        persist_bunker_config(&storage, &bunker_key(), &stored).unwrap();
        // The swap a publish makes once the grant write releases the relay
        // config lock.
        let fired = AtomicBool::new(false);
        let replacer = Arc::clone(&mobile);
        *mem.on_write.lock().unwrap() = Some(Box::new(move || {
            if !fired.swap(true, Ordering::AcqRel) {
                *replacer.live_bunker.lock().unwrap() = Some(LiveBunker {
                    handler: std::sync::Weak::new(),
                    serving: Arc::new(AtomicBool::new(true)),
                    generation: *replacer.live_generation.borrow(),
                    group: group(),
                    stop: Arc::new(tokio::sync::Notify::new()),
                    grants_read: true,
                    told_grants_unread: false,
                });
            }
        }));
        assert!(!ServerCallbacks::persist_permissions(
            &bridge,
            vec![remembered(&client)]
        ));
        *mem.on_write.lock().unwrap() = None;
        assert!(!load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap()
            .pending_revokes
            .is_empty());
    }

    // A client paired on the secret is listed by the core with its grant, so
    // a takeover before the platform's own listing lands keeps it.
    #[test]
    fn a_takeover_before_the_platform_lists_a_paired_client_keeps_it() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let x = nostr_sdk::Keys::generate().public_key();
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let x_secret = a_engine.connect_secret().unwrap();
        assert_eq!(
            connect_on(&mobile, &a_engine, x, &x_secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert_eq!(stored_config(&storage).authorized_clients, vec![x.to_hex()]);

        let (b_engine, b_running) =
            publish_and_serve(&mobile, &b, built_server(&mobile, &b, &url, &prompts));
        assert_eq!(
            connect_on(&mobile, &b_engine, x, &x_secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::Readmitted
        );
        assert!(stored_grant(&storage, &x).is_some());
        assert_eq!(stored_config(&storage).authorized_clients, vec![x.to_hex()]);
        stop_and_wait(&a, &a_running);
        stop_and_wait(&b, &b_running);
    }

    // A start after a pairing the platform has not listed yet keeps its
    // grant and restores it.
    #[test]
    fn a_start_after_a_pairing_the_platform_has_not_listed_keeps_it() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let x = nostr_sdk::Keys::generate().public_key();
        let a = BunkerHandler::new(Arc::clone(&mobile));
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        connect_on(&mobile, &a_engine, x, &a_engine.connect_secret().unwrap()).unwrap();
        stop_and_wait(&a, &a_running);

        let restored = a.grants_to_restore(&group(), &test_scope(&mobile)).unwrap();
        assert!(restored.iter().any(|app| app.pubkey == x));
        assert!(
            stored_grant(&storage, &x).is_some(),
            "the start's prune dropped the pairing"
        );
    }

    // A pairing that would take the client list past the cap is refused
    // before the secret is spent, and a listing write at the cap is refused
    // rather than evicting a listed client.
    #[test]
    fn a_pairing_at_the_cap_is_refused_and_spends_nothing() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let full: Vec<PublicKey> = (0..keep_nip46::PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| nostr_sdk::Keys::generate().public_key())
            .collect();
        save_listed(&mobile, &full);
        let x = nostr_sdk::Keys::generate().public_key();
        let a = BunkerHandler::new(Arc::clone(&mobile));
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let secret = a_engine.connect_secret().unwrap();
        assert!(connect_on(&mobile, &a_engine, x, &secret).is_err());
        assert_eq!(a_engine.connect_secret().unwrap().as_str(), secret.as_str());
        assert_eq!(
            stored_config(&storage).connect_secret.as_deref(),
            Some(secret.as_str())
        );
        assert!(stored_grant(&storage, &x).is_none());
        stop_and_wait(&a, &a_running);

        let bridge = CallbackBridge {
            grant_scope: test_scope(&mobile),
            ..bridge(&mobile)
        };
        make_live(&bridge);
        assert_eq!(
            ServerCallbacks::commit_pairing(&bridge, &x, &secret, "fresh", vec![remembered(&x)]),
            PairingCommit::Refused
        );
        let stored = stored_config(&storage);
        assert_eq!(stored.authorized_clients.len(), full.len());
        assert!(!stored.authorized_clients.contains(&x.to_hex()));
        assert_eq!(stored.connect_secret.as_deref(), Some(secret.as_str()));
        assert!(stored_grant(&storage, &x).is_none());
    }

    // A pairing whose snapshot does not hold the client's grant is refused,
    // and nothing is written or spent.
    #[test]
    fn a_paired_client_without_a_grant_in_the_snapshot_is_not_listed() {
        let (_mem, storage, mobile) = mem_mobile();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        save_listed(&mobile, &[y]);
        let bridge = scoped_bridge(&mobile);
        make_live(&bridge);
        assert_eq!(
            ServerCallbacks::commit_pairing(&bridge, &x, &secret, "fresh", vec![remembered(&y)]),
            PairingCommit::Refused
        );
        let stored = stored_config(&storage);
        assert_eq!(stored.authorized_clients, vec![y.to_hex()]);
        assert_eq!(stored.connect_secret.as_deref(), Some(secret.as_str()));
        assert!(stored_grant(&storage, &x).is_none());
        assert!(stored_grant(&storage, &y).is_none());
    }

    // A revoke the account check refuses after it was recorded as owed
    // still stops the account's live engine, so the client it names is not
    // served until the next start applies it.
    #[test]
    fn a_revoke_refused_by_the_account_check_stops_the_accounts_engine() {
        let (mem, _storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let x = nostr_sdk::Keys::generate().public_key();
        let a = BunkerHandler::new(Arc::clone(&mobile));
        let server = built_server(&mobile, &a, &url, &prompts);
        let serving = Arc::clone(&server.1);
        let (engine, running) = publish_and_serve(&mobile, &a, server);
        let secret = engine.connect_secret().unwrap();
        connect_on(&mobile, &engine, x, &secret).unwrap();

        mem.set_active_share_key(Some(group_b())).unwrap();
        assert!(matches!(
            a.revoke_recorded(
                &group(),
                RevokeTargets::Clients(std::collections::BTreeSet::from([x.to_hex()]))
            ),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(!serving.load(Ordering::Acquire));
        mem.set_active_share_key(Some(group())).unwrap();
        stop_and_wait(&a, &running);
    }

    // With no engine serving the account, a start whose grants cannot be
    // read serves none, and saves none, so a pairing on it is refused with
    // the secret unspent, and the grants that storage holds once it
    // recovers stay.
    #[test]
    fn a_cold_start_that_cannot_read_the_grants_serves_and_saves_none() {
        let (mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        let a = BunkerHandler::new(Arc::clone(&mobile));
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        connect_on(&mobile, &a_engine, x, &a_engine.connect_secret().unwrap()).unwrap();
        stop_and_wait(&a, &a_running);

        let b = BunkerHandler::new(Arc::clone(&mobile));
        *mem.unreadable.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        let (server, serving) = built_server(&mobile, &b, &url, &prompts);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let engine = server.handler();
        let grants = b
            .publish_server(
                server.bunker_url(),
                &engine,
                Arc::clone(&serving),
                *mobile.live_generation.borrow(),
                &group(),
                tx,
                None,
                &test_scope(&mobile),
            )
            .unwrap();
        *mem.unreadable.lock().unwrap() = None;
        assert!(grants.is_empty());
        mobile
            .runtime
            .block_on(engine.replace_restored_grants(&grants));
        let running = b.serve(server, rx, mobile.live_generation.subscribe(), serving);
        std::thread::sleep(Duration::from_millis(300));

        let secret = engine.connect_secret().unwrap();
        assert!(connect_on(&mobile, &engine, y, &secret).is_err());
        assert_eq!(engine.connect_secret().unwrap().as_str(), secret.as_str());
        assert_eq!(
            stored_config(&storage).connect_secret.as_deref(),
            Some(secret.as_str())
        );
        assert!(
            stored_grant(&storage, &x).is_some(),
            "a server that never read the grants wrote over them"
        );
        assert!(stored_grant(&storage, &y).is_none());
        stop_and_wait(&b, &running);
    }

    // A prompt is not raised for a server that no longer serves.
    #[test]
    fn a_server_that_no_longer_serves_asks_nobody() {
        let (_mem, _storage, mobile) = mem_mobile();
        let asked = Arc::new(AtomicUsize::new(0));
        let bridge = CallbackBridge {
            callbacks: Arc::new(ApprovesAndCounts(Arc::clone(&asked))),
            ..bridge(&mobile)
        };
        assert!(!ServerCallbacks::request_approval(&bridge, an_approval()).approved);
        assert_eq!(asked.load(Ordering::Acquire), 0);
    }

    // A start whose read of the grants at publish fails is refused before
    // it replaces anything, so the engine already serving keeps serving and
    // saving.
    #[test]
    fn a_publish_that_cannot_read_the_grants_leaves_the_live_engine_serving() {
        let (mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let x = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[x]);
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let (b_server, b_serving) = built_server(&mobile, &b, &url, &prompts);

        *mem.unreadable.lock().unwrap() = Some(crate::relay_config_key(Some(&group())));
        let published = b.publish_server(
            b_server.bunker_url(),
            &b_server.handler(),
            Arc::clone(&b_serving),
            *mobile.live_generation.borrow(),
            &group(),
            tokio::sync::oneshot::channel().0,
            None,
            &test_scope(&mobile),
        );
        *mem.unreadable.lock().unwrap() = None;
        assert!(published.is_err());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!a_running.is_finished());
        assert!(Arc::ptr_eq(&a.live_handler(&group()).unwrap(), &a_engine));
        let secret = a_engine.connect_secret().unwrap();
        assert_eq!(
            connect_on(&mobile, &a_engine, x, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        assert!(stored_grant(&storage, &x).is_some());
        stop_and_wait(&a, &a_running);
    }

    // A client unlisted after a start read the grants and before it
    // publishes is not served by the engine it publishes.
    #[test]
    fn a_client_unlisted_before_the_publish_is_not_served() {
        let (_mem, storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_relay, url) = mock_relay(&mobile);
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        save_listed(&mobile, &[x, y]);
        let (a, b) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let (a_engine, a_running) =
            publish_and_serve(&mobile, &a, built_server(&mobile, &a, &url, &prompts));
        let x_secret = a_engine.connect_secret().unwrap();
        connect_on(&mobile, &a_engine, x, &x_secret).unwrap();
        stop_and_wait(&a, &a_running);
        let b_built = built_server(&mobile, &b, &url, &prompts);

        set_listed(&mobile, vec![y.to_hex()]);
        assert!(stored_grant(&storage, &x).is_some());
        let (b_engine, b_running) = publish_and_serve(&mobile, &b, b_built);
        assert!(
            connect_on(&mobile, &b_engine, x, &x_secret).is_err(),
            "the engine served a client unlisted before it was published"
        );
        assert!(!mobile
            .runtime
            .block_on(b_engine.list_clients())
            .iter()
            .any(|app| app.pubkey == x));
        stop_and_wait(&b, &b_running);
    }

    // A start that publishes while the engine it replaces is writing its
    // grants waits for that write, so no write of the replaced engine lands
    // once the new one is published. The new engine is published from
    // another thread while the old one's write holds the relay config lock.
    #[test]
    fn a_publish_waits_for_the_replaced_engines_grant_write() {
        let (mem, _storage, mobile) = mem_mobile();
        let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let old = CallbackBridge {
            grant_scope: grant_scope(&transport, &GROUP).unwrap(),
            ..bridge(&mobile)
        };
        make_live(&old);
        let starter = Arc::new(BunkerHandler::new(Arc::clone(&mobile)));
        let engine = Arc::new(test_engine(None));
        let published = Arc::new(AtomicBool::new(false));
        let publisher = Arc::new(Mutex::new(None));
        let fired = Arc::new(AtomicBool::new(false));
        let published_during_the_write = Arc::new(AtomicBool::new(false));
        let hook = {
            let (mobile, starter, engine, published, publisher, fired, during) = (
                Arc::clone(&mobile),
                Arc::clone(&starter),
                Arc::clone(&engine),
                Arc::clone(&published),
                Arc::clone(&publisher),
                Arc::clone(&fired),
                Arc::clone(&published_during_the_write),
            );
            move || {
                if fired.swap(true, Ordering::AcqRel) {
                    return;
                }
                let (mobile, starter, engine, done) = (
                    Arc::clone(&mobile),
                    Arc::clone(&starter),
                    Arc::clone(&engine),
                    Arc::clone(&published),
                );
                let thread = std::thread::spawn(move || {
                    starter
                        .publish_server(
                            String::new(),
                            &engine,
                            Arc::new(AtomicBool::new(true)),
                            *mobile.live_generation.borrow(),
                            &group(),
                            tokio::sync::oneshot::channel().0,
                            None,
                            "",
                        )
                        .unwrap();
                    done.store(true, Ordering::Release);
                });
                std::thread::sleep(Duration::from_millis(300));
                during.store(published.load(Ordering::Acquire), Ordering::Release);
                *publisher.lock().unwrap() = Some(thread);
            }
        };
        // The only write from here is the old engine's grant write, made
        // with the relay config lock held.
        *mem.on_write.lock().unwrap() = Some(Box::new(hook));
        let client = nostr_sdk::Keys::generate().public_key();
        assert!(ServerCallbacks::persist_permissions(
            &old,
            vec![remembered(&client)]
        ));
        publisher.lock().unwrap().take().unwrap().join().unwrap();
        assert!(
            !published_during_the_write.load(Ordering::Acquire),
            "the new engine was published while the replaced one's grant write was landing"
        );
        assert!(published.load(Ordering::Acquire));
        assert!(Arc::ptr_eq(
            &starter.live_handler(&group()).unwrap(),
            &engine
        ));
    }

    // An engine stopped while its pairing commits still commits it whole:
    // the grant, the listing and the spent secret, and nothing is reported
    // as not saved.
    #[test]
    fn a_stop_during_a_pairing_leaves_the_pairing_whole() {
        let (mem, storage, mobile) = mem_mobile();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let bridge = CallbackBridge {
            callbacks: Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            ..bridge(&mobile)
        };
        make_live(&bridge);
        let serving = Arc::clone(&bridge.serving);
        let engine = test_engine(Some(Arc::new(bridge) as Arc<dyn ServerCallbacks>))
            .with_expected_secret(secret.to_string());
        *mem.on_write.lock().unwrap() = Some(Box::new(move || {
            serving.store(false, Ordering::Release);
        }));
        let client = nostr_sdk::Keys::generate().public_key();
        assert_eq!(
            connect_on(&mobile, &engine, client, &secret).unwrap(),
            keep_nip46::types::ConnectAuthorization::SecretMatched
        );
        *mem.on_write.lock().unwrap() = None;
        let stored = stored_config(&storage);
        assert!(stored.authorized_clients.contains(&client.to_hex()));
        assert_ne!(stored.connect_secret.as_deref(), Some(secret.as_str()));
        assert!(stored_grant(&storage, &client).is_some());
        assert!(logs
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|e| e.action != keep_nip46::types::GRANT_NOT_SAVED));
    }

    // Two engines serving one account hold the same secret. Once one has
    // spent it, the other cannot write its own replacement over the first.
    #[test]
    fn a_secret_another_engine_spent_is_not_replaced_again() {
        let (_mem, storage, mobile) = mem_mobile();
        let (_, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let (first, second) = (scoped_bridge(&mobile), scoped_bridge(&mobile));
        let [x, y] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        make_live(&first);
        assert_eq!(
            ServerCallbacks::commit_pairing(&first, &x, &secret, "fresh-1", vec![remembered(&x)]),
            PairingCommit::Saved
        );
        make_live(&second);
        assert_eq!(
            ServerCallbacks::commit_pairing(&second, &y, &secret, "fresh-2", vec![remembered(&y)]),
            PairingCommit::Refused
        );
        let stored_secret = || {
            load_bunker_config(&storage, &bunker_key())
                .unwrap()
                .unwrap()
                .connect_secret
        };
        assert_eq!(stored_secret().as_deref(), Some("fresh-1"));
        assert_eq!(
            ServerCallbacks::commit_pairing(
                &second,
                &y,
                "fresh-1",
                "fresh-2",
                vec![remembered(&y)]
            ),
            PairingCommit::Saved
        );
        assert_eq!(stored_secret().as_deref(), Some("fresh-2"));
    }

    // A later start on the account supersedes the engine an earlier one
    // published, whose URL is then not given out.
    #[test]
    fn a_superseded_engine_gives_out_no_url() {
        let (_mem, _storage, mobile) = mem_mobile();
        let publish = |starter: &BunkerHandler, engine: &Arc<SignerHandler>| {
            let (tx, _rx) = tokio::sync::oneshot::channel();
            starter
                .publish_server(
                    "bunker://url?secret=s".into(),
                    engine,
                    Arc::new(AtomicBool::new(true)),
                    *mobile.live_generation.borrow(),
                    &group(),
                    tx,
                    None,
                    "",
                )
                .unwrap();
        };
        let (earlier, later) = (
            BunkerHandler::new(Arc::clone(&mobile)),
            BunkerHandler::new(Arc::clone(&mobile)),
        );
        let old_engine = Arc::new(test_engine(None).with_expected_secret("s".into()));
        publish(&earlier, &old_engine);
        assert!(earlier.get_bunker_url().is_some());
        let new_engine = Arc::new(test_engine(None).with_expected_secret("s".into()));
        publish(&later, &new_engine);
        assert!(later.get_bunker_url().is_some());
        assert_eq!(earlier.get_bunker_url(), None);
    }

    // Rotating the credentials makes every client pair again: none stays
    // listed.
    #[test]
    fn rotating_the_credentials_lists_no_client() {
        let (_mem, storage, mobile) = mem_mobile();
        let client = nostr_sdk::Keys::generate().public_key();
        load_or_create_bunker_keys(&mobile, &group()).unwrap();
        set_listed(&mobile, vec![client.to_hex()]);
        BunkerHandler::new(Arc::clone(&mobile))
            .rotate_bunker_credentials(None)
            .unwrap();
        let stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        assert!(stored.authorized_clients.is_empty());
    }

    // A revoke that cannot be recorded, whose fallback rotation lands,
    // unlists the revoked client in that write and leaves the others listed.
    #[test]
    fn a_fallback_rotation_unlists_the_revoked_client() {
        let (mem, storage, mobile) = mem_mobile();
        let [a, b] = [(); 2].map(|()| nostr_sdk::Keys::generate().public_key());
        load_or_create_bunker_keys(&mobile, &group()).unwrap();
        set_listed(&mobile, vec![a.to_hex(), b.to_hex()]);
        let transport = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap()
            .transport_secret;
        *mem.fail_writes_to.lock().unwrap() = Some(crate::BUNKER_REVOKE_PENDING_KEY.into());
        *mem.fail_next_writes_to.lock().unwrap() = Some((bunker_key(), 1));
        assert!(BunkerHandler::new(Arc::clone(&mobile))
            .revoke_client(a.to_hex(), None)
            .is_err());
        let stored = load_bunker_config(&storage, &bunker_key())
            .unwrap()
            .unwrap();
        assert_ne!(stored.transport_secret, transport, "rotated");
        assert_eq!(stored.authorized_clients, vec![b.to_hex()]);
    }

    // A published URL whose engine is gone is not given out.
    #[test]
    fn the_url_of_a_dropped_engine_reads_as_not_running() {
        let (_mem, _storage, mobile) = mem_mobile();
        let engine = Arc::new(test_engine(None).with_expected_secret("s".into()));
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        let (tx, _rx) = tokio::sync::oneshot::channel();
        starter
            .publish_server(
                "bunker://url?secret=s".into(),
                &engine,
                Arc::new(AtomicBool::new(true)),
                *mobile.live_generation.borrow(),
                &group(),
                tx,
                None,
                "",
            )
            .unwrap();
        assert!(starter.get_bunker_url().is_some());
        drop(engine);
        assert_eq!(starter.get_bunker_url(), None);
    }

    // The URL of a server torn down since it was published is not given
    // out, even once its account is active again.
    #[test]
    fn the_url_of_a_torn_down_server_reads_as_not_running() {
        let (_mem, _storage, mobile) = mem_mobile();
        let prompts = Arc::new(AtomicUsize::new(0));
        let (_bunker_relay, bunker_url) = mock_relay(&mobile);
        let starter = BunkerHandler::new(Arc::clone(&mobile));
        serve_for_nostrconnect(&mobile, &starter, &bunker_url, None, &prompts);
        assert_eq!(starter.get_bunker_url(), Some(String::new()));

        mobile
            .live_generation
            .send_modify(|g| *g = g.wrapping_add(1));
        assert_eq!(starter.get_bunker_url(), None);
        starter.stop_bunker();
    }

    fn erase_list_bytes(mem: &MemStorage) -> Option<Vec<u8>> {
        mem.data
            .lock()
            .unwrap()
            .get(crate::BUNKER_ERASE_PENDING_KEY)
            .cloned()
    }

    // A list of states left to erase that does not parse holds no import
    // back and is never dropped: a group pending before the list broke is
    // imported again with its old state erased, even after a restart, and
    // an access leaves the list as it is.
    #[test]
    fn a_corrupt_erase_list_does_not_block_an_import() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        let old_transport = seed_account(&mobile, imported_group, &client);
        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_ERASE_PENDING_KEY,
            std::slice::from_ref(&imported),
        )
        .unwrap();
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_ERASE_PENDING_KEY.into(), b"not json".to_vec());
        // As after a restart, with nothing read yet.
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        mobile.get_bunker_config().unwrap();
        assert_eq!(
            erase_list_bytes(&mem),
            Some(b"not json".to_vec()),
            "an access leaves the list"
        );

        use nostr_sdk::ToBech32;
        let nsec = keys.secret_key().to_bech32().unwrap();
        let info = mobile
            .import_nsec(nsec.into_bytes(), "imported".into())
            .unwrap();
        assert_eq!(info.group_pubkey, imported);
        assert!(config_of(&storage, &imported).is_none());
        assert!(grants_of(&storage, Some(&imported)).is_empty());
        let (transport, _) = load_or_create_bunker_keys(&mobile, &imported).unwrap();
        assert_ne!(*transport, old_transport);

        mem.set_active_share_key(Some(group_b())).unwrap();
        mobile.get_bunker_config().unwrap();
        assert_eq!(erase_list_bytes(&mem), Some(b"not json".to_vec()));
    }

    // An erase list that cannot be read blocks no delete or discard, and the
    // gone share's state is erased before it goes, so a fault after the
    // delete leaves nothing behind for an import of the group once storage
    // reads again.
    #[test]
    fn an_unreadable_erase_list_still_erases_a_deleted_share() {
        let (mem, storage, mobile) = mem_mobile();
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        mem.hold(&[&imported, &group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        let old_transport = seed_account(&mobile, imported_group, &client);
        seed_account(&mobile, GROUP, &client);
        mem.corrupt(crate::BUNKER_ERASE_PENDING_KEY);
        let faulting = Arc::clone(&mem);
        *mem.on_delete.lock().unwrap() = Some((
            imported.clone(),
            Box::new(move || faulting.registry_faults.store(100, Ordering::Release)),
        ));

        mobile.delete_share_by_key(imported.clone()).unwrap();
        mem.registry_faults.store(0, Ordering::Release);
        assert!(!mem.held().contains(&imported));
        assert!(config_of(&storage, &imported).is_none());
        assert!(grants_of(&storage, Some(&imported)).is_empty());

        mem.quarantine_share_by_key(group()).unwrap();
        assert!(matches!(
            mobile.discard_lost_share(group()).unwrap(),
            crate::QuarantineDiscard::Discarded { .. }
        ));
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());

        *mem.unreadable.lock().unwrap() = None;
        use nostr_sdk::ToBech32;
        let nsec = keys.secret_key().to_bech32().unwrap();
        mobile
            .import_nsec(nsec.into_bytes(), "imported".into())
            .unwrap();
        assert!(config_of(&storage, &imported).is_none());
        assert!(grants_of(&storage, Some(&imported)).is_empty());
        let (transport, _) = load_or_create_bunker_keys(&mobile, &imported).unwrap();
        assert_ne!(*transport, old_transport);
    }

    fn erase_list(storage: &Arc<dyn SecureStorage>) -> Vec<String> {
        crate::persistence::load_group_set(storage, crate::BUNKER_ERASE_PENDING_KEY)
            .unwrap()
            .unwrap()
    }

    /// Runs an import of a group whose state was left behind, a delete, and
    /// a discard of a lost share, each with the record `unreadable` names
    /// for its group failing every read, and checks each goes ahead with the
    /// group's config deleted, the group left to erase, and its grants
    /// unserved. Once the record reads, an access finishes the erase of the
    /// gone groups.
    fn erase_with_an_unreadable_record(unreadable: impl Fn(&str) -> String) {
        for op in ["import", "delete", "discard"] {
            let (mem, storage, mobile) = mem_mobile();
            let keys = nostr_sdk::Keys::generate();
            let target = keys.public_key().to_hex();
            let target_group: [u8; 32] = hex::decode(&target).unwrap().try_into().unwrap();
            if op == "import" {
                mem.hold(&[&group_b()]);
            } else {
                mem.hold(&[&target, &group_b()]);
            }
            mem.set_active_share_key(Some(group_b())).unwrap();
            let client = nostr_sdk::Keys::generate().public_key();
            let old_transport = seed_account(&mobile, target_group, &client);
            mem.corrupt(&unreadable(&target));

            match op {
                "import" => {
                    use nostr_sdk::ToBech32;
                    let nsec = keys.secret_key().to_bech32().unwrap();
                    mobile
                        .import_nsec(nsec.into_bytes(), "imported".into())
                        .unwrap();
                }
                "delete" => mobile.delete_share_by_key(target.clone()).unwrap(),
                _ => {
                    mem.quarantine_share_by_key(target.clone()).unwrap();
                    assert!(matches!(
                        mobile.discard_lost_share(target.clone()).unwrap(),
                        crate::QuarantineDiscard::Discarded { .. }
                    ));
                }
            }
            assert!(config_of(&storage, &target).is_none(), "{op}");
            assert!(erase_list(&storage).contains(&target), "{op}");

            *mem.unreadable.lock().unwrap() = None;
            if op == "import" {
                mem.hold(&[&group_b(), &target]);
                let (transport, _) = load_or_create_bunker_keys(&mobile, &target).unwrap();
                assert_ne!(*transport, old_transport);
                let scope = grant_scope(&transport, &target_group).unwrap();
                assert!(mobile.load_bunker_permissions(&target, &scope).is_empty());
                assert!(grants_of(&storage, Some(&target)).is_empty(), "{op}");
                assert!(!erase_list(&storage).contains(&target), "{op}");
                assert!(mobile
                    .get_bunker_config()
                    .unwrap()
                    .authorized_clients
                    .is_empty());
            } else {
                assert!(!mem.held().contains(&target), "{op}");
                mobile.get_bunker_config().unwrap();
                assert!(grants_of(&storage, Some(&target)).is_empty(), "{op}");
                assert!(!erase_pending(&mem), "{op}");
            }
        }
    }

    // An owner key that cannot be read holds back no import, delete or
    // discard: each deletes the group's config and leaves the rest to erase.
    #[test]
    fn an_unreadable_owner_key_blocks_no_erase() {
        erase_with_an_unreadable_record(|_| crate::BUNKER_LEGACY_OWNER_KEY.to_owned());
    }

    // A relay config that cannot be read holds back no import, delete or
    // discard of its group, and the grants left in it are never served.
    #[test]
    fn an_unreadable_relay_config_blocks_no_erase() {
        erase_with_an_unreadable_record(|group| crate::relay_config_key(Some(group)));
    }

    // A delete that cannot read whether another share of the group stays
    // held still erases the state before the share goes, even with the
    // list of states left to erase unreadable.
    #[test]
    fn a_delete_unsure_of_a_legacy_copy_erases_first() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        mem.legacy_unreadable.store(true, Ordering::Release);
        mem.corrupt(crate::BUNKER_ERASE_PENDING_KEY);
        let observed = Arc::clone(&storage);
        let erased_first = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&erased_first);
        *mem.before_delete.lock().unwrap() = Some((
            group(),
            Box::new(move || {
                seen.store(
                    config_of(&observed, &group()).is_none()
                        && grants_of(&observed, Some(&group())).is_empty(),
                    Ordering::Release,
                );
            }),
        ));

        mobile.delete_share_by_key(group()).unwrap();
        assert!(mem.before_delete.lock().unwrap().is_none());
        assert!(erased_first.load(Ordering::Acquire));
        assert!(!mem.held().contains(&group()));
        assert!(config_of(&storage, &group()).is_none());
    }

    // An import of a group left to erase whose shares held cannot be read
    // still erases it, by the list, and lets go of the mark.
    #[test]
    fn an_import_unsure_of_the_shares_held_erases_by_the_list() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_ERASE_PENDING_KEY,
            &[group()],
        )
        .unwrap();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        mem.registry_faults.store(1, Ordering::Release);

        mobile.erase_pending_before_import(&group()).unwrap();
        assert_eq!(mem.registry_faults.load(Ordering::Acquire), 0);
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert!(!erase_list(&storage).contains(&group()));
    }

    /// A device-wide record from before accounts, with grants scoped to
    /// `owner`, whose move stays blocked while the global relay config
    /// cannot be read, on a device holding `held` with `active` selected.
    fn blocked_old_record(
        held: &[&str],
        active: &str,
        owner: [u8; 32],
    ) -> (
        Arc<MemStorage>,
        Arc<dyn SecureStorage>,
        Arc<KeepMobile>,
        PublicKey,
    ) {
        let mem = Arc::new(MemStorage::default());
        mem.hold(held);
        mem.set_active_share_key(Some(active.to_owned())).unwrap();
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, Some(owner));
        mem.corrupt(&crate::relay_config_key(None));
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        (mem, storage, mobile, client)
    }

    fn import_key(
        mobile: &KeepMobile,
        keys: &nostr_sdk::Keys,
    ) -> Result<crate::ShareInfo, KeepMobileError> {
        use nostr_sdk::ToBech32;
        let nsec = keys.secret_key().to_bech32().unwrap();
        mobile.import_nsec(nsec.into_bytes(), "imported".into())
    }

    /// `group`'s bunker serves nothing from the old record: a new transport
    /// key, no clients, and no grant under its scope.
    fn assert_serves_nothing_old(
        mobile: &KeepMobile,
        storage: &Arc<dyn SecureStorage>,
        group: &str,
    ) {
        let (transport, _) = load_or_create_bunker_keys(mobile, group).unwrap();
        assert_ne!(*transport, [5u8; 32]);
        assert!(config_of(storage, group)
            .unwrap()
            .authorized_clients
            .is_empty());
        let group_bytes: [u8; 32] = hex::decode(group).unwrap().try_into().unwrap();
        let scope = grant_scope(&transport, &group_bytes).unwrap();
        assert!(mobile.load_bunker_permissions(group, &scope).is_empty());
    }

    // An old record whose move is blocked when the share of the group it
    // would go to is imported has that group's state erased under it, so
    // once the move can run the record is discarded rather than given to
    // the imported share.
    #[test]
    fn an_old_record_blocked_while_its_group_was_erased_is_discarded() {
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let (mem, storage, mobile, _) =
            blocked_old_record(&[&group_b()], &group_b(), imported_group);

        import_key(&mobile, &keys).unwrap();
        mem.hold(&[&group_b(), &imported]);
        *mem.unreadable.lock().unwrap() = None;

        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert!(old_record_bytes(&mem).is_none());
        assert!(relay_record(&storage, None)
            .unwrap()
            .bunker_permissions
            .is_empty());
        assert!(grants_of(&storage, Some(&imported)).is_empty());
        assert_serves_nothing_old(&mobile, &storage, &imported);
    }

    fn disowned_list(mem: &MemStorage) -> Option<Vec<u8>> {
        mem.data
            .lock()
            .unwrap()
            .get(crate::BUNKER_OLD_RECORD_DISOWNED_KEY)
            .cloned()
    }

    // An old record that goes to another held account once its move can run
    // moves there as before, whatever was erased while it waited, and the
    // accounts it may not go to are let go of.
    #[test]
    fn an_old_record_for_another_account_still_moves_there() {
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let (mem, storage, mobile, client) = blocked_old_record(&[&group_b()], &group_b(), GROUP_B);

        import_key(&mobile, &keys).unwrap();
        assert!(disowned_list(&mem).is_some());
        mem.hold(&[&group_b(), &imported]);
        *mem.unreadable.lock().unwrap() = None;

        mobile.get_bunker_config().unwrap();
        assert!(old_record_bytes(&mem).is_none());
        let moved = config_of(&storage, &group_b()).unwrap();
        assert_eq!(moved.transport_secret, Some(hex::encode([5u8; 32])));
        assert_eq!(moved.authorized_clients, vec![client.to_hex()]);
        assert_eq!(grants_of(&storage, Some(&group_b())), vec![client.to_hex()]);
        assert!(disowned_list(&mem).is_none());
        assert_serves_nothing_old(&mobile, &storage, &imported);
    }

    // A delete that leaves the old record in place for the active account
    // records the deleted group, so the record is discarded rather than
    // given to a share of it imported again.
    #[test]
    fn an_old_record_left_by_a_delete_does_not_reach_the_share_imported_again() {
        let keys = nostr_sdk::Keys::generate();
        let deleted = keys.public_key().to_hex();
        let deleted_group: [u8; 32] = hex::decode(&deleted).unwrap().try_into().unwrap();
        let (mem, storage, mobile, _) =
            blocked_old_record(&[&deleted, &group_b()], &group_b(), deleted_group);

        mobile.delete_share_by_key(deleted.clone()).unwrap();
        assert!(
            old_record_bytes(&mem).is_some(),
            "left for the active account"
        );
        import_key(&mobile, &keys).unwrap();
        mem.hold(&[&group_b(), &deleted]);
        *mem.unreadable.lock().unwrap() = None;

        mobile.get_bunker_config().unwrap();
        assert!(old_record_bytes(&mem).is_none());
        assert!(disowned_list(&mem).is_none());
        assert!(grants_of(&storage, Some(&deleted)).is_empty());
        assert_serves_nothing_old(&mobile, &storage, &deleted);
    }

    // An import whose group cannot be recorded as one the old record may
    // not go to deletes the record instead, and goes ahead. Grants left in a
    // global relay config that could not be read then stay under the
    // deleted transport key's scope, which nothing serves.
    #[test]
    fn an_old_record_that_cannot_be_disowned_is_deleted() {
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let (mem, storage, mobile, _) =
            blocked_old_record(&[&group_b()], &group_b(), imported_group);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::BUNKER_OLD_RECORD_DISOWNED_KEY.into());

        import_key(&mobile, &keys).unwrap();
        assert!(old_record_bytes(&mem).is_none());
        *mem.fail_writes_to.lock().unwrap() = None;
        mem.hold(&[&group_b(), &imported]);
        *mem.unreadable.lock().unwrap() = None;

        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert_serves_nothing_old(&mobile, &storage, &imported);
    }

    // While the accounts the old record may not go to cannot be read, its
    // move to the account it resolves to waits, so that account serves
    // nothing, until the record is discarded by hand.
    #[test]
    fn an_unreadable_disowned_list_holds_the_move_back() {
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let (mem, storage, mobile, _) =
            blocked_old_record(&[&group_b()], &group_b(), imported_group);

        import_key(&mobile, &keys).unwrap();
        mem.hold(&[&group_b(), &imported]);
        mem.corrupt(crate::BUNKER_OLD_RECORD_DISOWNED_KEY);

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            handler.stored_bunker_enabled(&imported),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        assert!(matches!(
            mobile.get_bunker_config(),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        assert!(matches!(
            handler.legacy_bunker_owner(),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        assert!(old_record_bytes(&mem).is_some());
        assert!(config_of(&storage, &imported).is_none());
        assert!(grants_of(&storage, Some(&imported)).is_empty());

        handler
            .discard_unreadable_bunker_record(None, None)
            .unwrap();
        assert!(old_record_bytes(&mem).is_none());
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
        assert_serves_nothing_old(&mobile, &storage, &imported);
    }

    // While a legacy single share's metadata does not read, an import of a
    // group with bunker state left behind erases it, as that share may or
    // may not hold the group, so the import starts with a new transport
    // key, no clients and no old grants.
    #[test]
    fn an_import_unsure_of_a_legacy_copy_erases_state_left_behind() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        let old_transport = seed_account(&mobile, imported_group, &client);
        mem.legacy_unreadable.store(true, Ordering::Release);

        import_key(&mobile, &keys).unwrap();
        assert!(mem.data.lock().unwrap().contains_key(&imported));
        assert!(config_of(&storage, &imported).is_none());
        assert!(grants_of(&storage, Some(&imported)).is_empty());

        mem.hold(&[&group_b(), &imported]);
        let (transport, _) = load_or_create_bunker_keys(&mobile, &imported).unwrap();
        assert_ne!(*transport, old_transport);
        assert!(config_of(&storage, &imported)
            .unwrap()
            .authorized_clients
            .is_empty());
        let scope = grant_scope(&transport, &imported_group).unwrap();
        assert!(mobile.load_bunker_permissions(&imported, &scope).is_empty());
    }

    // A held group left to erase keeps the grants made under its current
    // transport key, and loses those under any other, when the erases left
    // are finished.
    #[test]
    fn a_held_group_left_to_erase_keeps_only_its_current_grants() {
        for stale in [false, true] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            let client = nostr_sdk::Keys::generate().public_key();
            seed_account(&mobile, GROUP, &client);
            if stale {
                let key = crate::relay_config_key(Some(&group()));
                let mut relays = crate::persistence::load_relay_config(&storage, &key)
                    .unwrap()
                    .unwrap();
                relays.bunker_permissions_scope = Some(grant_scope(&[9u8; 32], &GROUP).unwrap());
                crate::persistence::persist_relay_config(&storage, &key, &relays).unwrap();
            }
            crate::persistence::persist_group_set(
                &storage,
                crate::BUNKER_ERASE_PENDING_KEY,
                &[group()],
            )
            .unwrap();
            let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());

            mobile.get_bunker_config().unwrap();
            assert!(!erase_list(&storage).contains(&group()), "stale {stale}");
            assert!(config_of(&storage, &group()).is_some(), "stale {stale}");
            assert_eq!(
                grants_of(&storage, Some(&group())).is_empty(),
                stale,
                "stale {stale}"
            );
        }
    }

    // A disabled old record reads as turned off for the account it goes to,
    // even while the accounts it may not go to cannot be read.
    #[test]
    fn a_disabled_old_record_reads_turned_off_with_an_unreadable_disowned_list() {
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let (mem, storage, mobile, _) =
            blocked_old_record(&[&group_b()], &group_b(), imported_group);
        let mut old = load_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY)
            .unwrap()
            .unwrap();
        old.enabled = false;
        persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &old).unwrap();

        import_key(&mobile, &keys).unwrap();
        mem.hold(&[&group_b(), &imported]);
        mem.corrupt(crate::BUNKER_OLD_RECORD_DISOWNED_KEY);

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            handler.stored_bunker_enabled(&imported),
            Ok(false)
        ));
    }

    // Bunker state left for a group no share holds, by whatever means and
    // with no erase recorded, is erased when a share of the group is
    // imported, so it starts with new keys, no clients and no grants.
    #[test]
    fn an_import_erases_state_left_for_a_group_not_held() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let keys = nostr_sdk::Keys::generate();
        let imported = keys.public_key().to_hex();
        let imported_group: [u8; 32] = hex::decode(&imported).unwrap().try_into().unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        let old_transport = seed_account(&mobile, imported_group, &client);
        let old_secret = config_of(&storage, &imported).unwrap().connect_secret;
        assert!(!erase_pending(&mem));

        use nostr_sdk::ToBech32;
        let nsec = keys.secret_key().to_bech32().unwrap();
        mobile
            .import_nsec(nsec.into_bytes(), "imported".into())
            .unwrap();
        assert!(config_of(&storage, &imported).is_none());
        assert!(grants_of(&storage, Some(&imported)).is_empty());
        assert_eq!(
            relay_record(&storage, Some(&imported))
                .unwrap()
                .frost_relays,
            vec!["wss://kept.example.com".to_string()]
        );
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &imported).unwrap();
        assert_ne!(*transport, old_transport);
        assert_ne!(Some(secret.as_str().to_owned()), old_secret);
        assert!(mobile
            .get_bunker_config()
            .unwrap()
            .authorized_clients
            .is_empty());
    }

    // A bunker access between a delete's mark and its storage delete lets
    // the mark go while the share is still held. When the shares held cannot
    // be read after the delete, the group is marked again, so an import of
    // it later starts fresh.
    #[test]
    fn an_access_during_a_delete_does_not_lose_its_erase() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP, &client);
        let accessing = Arc::clone(&mobile);
        let faulting = Arc::clone(&mem);
        *mem.before_delete.lock().unwrap() = Some((
            group(),
            Box::new(move || {
                seed_account(&accessing, GROUP, &client);
                accessing.get_bunker_config().unwrap();
                assert!(!erase_pending(&faulting), "the access let the mark go");
                faulting.registry_faults.store(100, Ordering::Release);
            }),
        ));
        mobile.delete_share_by_key(group()).unwrap();
        mem.registry_faults.store(0, Ordering::Release);
        assert!(mem.before_delete.lock().unwrap().is_none());
        assert!(!mem.held().contains(&group()));
        assert!(erase_pending(&mem), "marked again");
        assert!(config_of(&storage, &group()).is_some());

        mobile.erase_pending_before_import(&group()).unwrap();
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert!(!erase_pending(&mem));
    }

    // A delete that cannot read the shares held afterwards does not write
    // over a list that does not parse.
    #[test]
    fn a_corrupt_erase_list_is_not_written_over() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.set_active_share_key(Some(group_b())).unwrap();
        seed_account(&mobile, GROUP, &nostr_sdk::Keys::generate().public_key());
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_ERASE_PENDING_KEY.into(), b"not json".to_vec());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        mem.registry_reads_before_fault.store(1, Ordering::Release);
        mem.registry_faults.store(1, Ordering::Release);

        mobile.delete_share_by_key(group()).unwrap();
        assert_eq!(mem.registry_faults.load(Ordering::Acquire), 0);
        assert_eq!(erase_list_bytes(&mem), Some(b"not json".to_vec()));
    }

    // An owner key that does not parse is an error rather than `None`, an
    // erase leaves it, and the clear removes it.
    #[test]
    fn a_corrupt_legacy_owner_key_errors_until_cleared() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_OWNER_KEY.into(), b"not json".to_vec());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            handler.legacy_bunker_owner(),
            Err(KeepMobileError::BunkerLegacyOwnerUnreadable)
        ));
        mobile.delete_share_by_key(group_b()).unwrap();
        assert!(
            matches!(
                handler.legacy_bunker_owner(),
                Err(KeepMobileError::BunkerLegacyOwnerUnreadable)
            ),
            "the erase leaves the key"
        );
        handler.clear_legacy_bunker_owner().unwrap();
        assert_eq!(handler.legacy_bunker_owner().unwrap(), None);
    }

    // A bunker serving the group when it is deleted writes back neither
    // grants nor keys after the erase before the delete, even when the
    // shares held cannot be read after it.
    #[test]
    fn a_serving_bunker_writes_nothing_back_after_the_erase_before_a_delete() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        let transport = seed_account(&mobile, GROUP, &client);
        let generation = *mobile.live_generation.borrow();
        let serving = Arc::clone(&mobile);
        let faulting = Arc::clone(&mem);
        *mem.before_delete.lock().unwrap() = Some((
            group(),
            Box::new(move || {
                serving
                    .persist_bunker_permissions(
                        &group(),
                        vec![remembered(&client)],
                        &grant_scope(&transport, &GROUP).unwrap(),
                        || *serving.live_generation.borrow() == generation,
                    )
                    .unwrap();
                assert!(matches!(
                    super::load_or_create_bunker_keys(&serving, &group(), generation),
                    Err(KeepMobileError::BunkerNotRunning)
                ));
                faulting.registry_faults.store(100, Ordering::Release);
            }),
        ));

        mobile.delete_share_by_key(group()).unwrap();
        mem.registry_faults.store(0, Ordering::Release);
        assert!(mem.before_delete.lock().unwrap().is_none());
        assert!(!mem.held().contains(&group()));
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
    }

    // A delete whose bunker state will not erase is refused, removing no
    // share and leaving the account selected, and goes ahead once the
    // fault passes.
    #[test]
    fn a_delete_whose_erase_fails_removes_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        let transport = seed_account(&mobile, GROUP, &client);
        *mem.fail_deletes_before.lock().unwrap() = Some(bunker_key());

        assert!(mobile.delete_share_by_key(group()).is_err());
        assert!(mem.held().contains(&group()));
        assert!(matches!(
            mem.read_active_share_key(),
            crate::signing_policy::StorageRead::Found { value } if value == group()
        ));
        let kept = config_of(&storage, &group()).unwrap();
        assert_eq!(kept.transport_secret, Some(hex::encode(transport)));
        assert_eq!(kept.authorized_clients, vec![client.to_hex()]);

        *mem.fail_deletes_before.lock().unwrap() = None;
        mobile.delete_share_by_key(group()).unwrap();
        assert!(!mem.held().contains(&group()));
        assert!(config_of(&storage, &group()).is_none());
        assert!(grants_of(&storage, Some(&group())).is_empty());
        assert!(!erase_pending(&mem));
    }

    // A name of hidden characters alone lists as the next name known for
    // the client, and the fallback when every name is.
    #[test]
    fn a_name_of_hidden_characters_lists_as_the_next_one() {
        let (_mem, _storage, mobile) = mem_mobile();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        persist_remembered(&mobile, &[client]);
        let name_metadata = |name: &str| {
            with_bunker_config(&mobile, &group(), |stored| {
                stored.client_metadata.insert(
                    client.to_hex(),
                    crate::persistence::StoredClientMetadata {
                        name: name.into(),
                        connected_at: 1,
                    },
                );
                persist_bunker_config(&mobile.storage, &bunker_key(), stored)
            })
            .unwrap()
        };
        name_metadata("\u{200B}\u{202E}\u{2066}");
        assert_eq!(handler.list_bunker_clients(None).unwrap()[0].name, "client");

        let (transport, _) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let mut hidden = remembered(&client);
        hidden.name = "\u{FEFF}".into();
        mobile
            .persist_bunker_permissions(
                &group(),
                vec![hidden],
                &grant_scope(&transport, &GROUP).unwrap(),
                || true,
            )
            .unwrap();
        assert_eq!(
            handler.list_bunker_clients(None).unwrap()[0].name,
            fallback_client_name(&client)
        );
    }

    // A listing or client state read for an account no longer active is
    // refused, and each record names the account it was read for.
    #[test]
    fn a_read_for_another_account_is_refused() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let client = nostr_sdk::Keys::generate().public_key();
        save_listed(&mobile, &[client]);

        let records = handler
            .list_bunker_clients(Some(group().to_uppercase()))
            .unwrap();
        assert_eq!(records[0].account, Some(group()));
        handler
            .bunker_client_state(client.to_hex(), Some(group()))
            .unwrap();
        assert!(matches!(
            handler.list_bunker_clients(Some(group_b())),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
        assert!(matches!(
            handler.bunker_client_state(client.to_hex(), Some(group_b())),
            Err(KeepMobileError::BunkerConfigChanged)
        ));
    }

    // The account the old bunker record went to is reported until it is
    // cleared or its state erased. A record not moved yet is an error, never
    // `None`, even when its account is recorded.
    #[test]
    fn the_legacy_owner_is_reported_until_cleared_or_erased() {
        let unreadable = || {
            let mem = Arc::new(MemStorage::default());
            mem.hold(&[&group(), &group_b()]);
            let storage: Arc<dyn SecureStorage> = mem.clone();
            write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
            mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
            let mobile = Arc::new(KeepMobile::new(storage).unwrap());
            (mem, BunkerHandler::new(mobile))
        };
        let (_mem, handler) = unreadable();
        assert!(matches!(
            handler.legacy_bunker_owner(),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        handler
            .discard_unreadable_bunker_record(None, None)
            .unwrap();
        assert_eq!(handler.legacy_bunker_owner().unwrap(), None, "discarded");

        let mem = Arc::new(MemStorage::default());
        mem.hold(&[&group(), &group_b()]);
        let storage: Arc<dyn SecureStorage> = mem.clone();
        let mut legacy = write_legacy(&storage, &nostr_sdk::Keys::generate().public_key(), None);
        legacy.migrated_to = Some(group_b());
        persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
        mem.corrupt(&crate::bunker_config_key(&group_b()));
        let handler = BunkerHandler::new(Arc::new(KeepMobile::new(storage).unwrap()));
        assert!(
            matches!(
                handler.legacy_bunker_owner(),
                Err(e) if !matches!(e, KeepMobileError::BunkerLegacyOwnerUnreadable)
            ),
            "blocked with its account known"
        );
        *mem.unreadable.lock().unwrap() = None;
        assert_eq!(handler.legacy_bunker_owner().unwrap(), Some(group_b()));
        handler.clear_legacy_bunker_owner().unwrap();
        assert_eq!(
            handler.legacy_bunker_owner().unwrap(),
            None,
            "a completed move is not reported again"
        );

        for ending in ["clear", "delete"] {
            let (mem, _storage, mobile) = mem_mobile();
            mem.hold(&[&group(), &group_b()]);
            write_legacy(
                &mobile.storage,
                &nostr_sdk::Keys::generate().public_key(),
                None,
            );
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            assert_eq!(
                handler.legacy_bunker_owner().unwrap(),
                Some(group()),
                "{ending}"
            );
            assert!(old_record_bytes(&mem).is_none());
            if ending == "clear" {
                handler.clear_legacy_bunker_owner().unwrap();
            } else {
                mobile.delete_share_by_key(group()).unwrap();
            }
            assert_eq!(handler.legacy_bunker_owner().unwrap(), None, "{ending}");
        }
    }

    struct RecordsConnects(Mutex<Vec<(String, String)>>);
    impl BunkerCallbacks for RecordsConnects {
        fn on_log(&self, _event: BunkerLogEvent) {}
        fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
            BunkerApprovalResult {
                approved: false,
                remember: BunkerRememberDuration::JustThisTime,
            }
        }
        fn on_connect(&self, pubkey: String, name: String, _a: ConnectAuthorization) {
            self.0.lock().unwrap().push((pubkey, name));
        }
    }

    // A `bunker://` client that connects through the engine and is then
    // listed by a config save lists under the name its connect reported.
    #[test]
    fn a_bunker_client_lists_under_its_connect_name() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (transport, secret) = load_or_create_bunker_keys(&mobile, &group()).unwrap();
        let (_relay, url) = mock_relay(&mobile);
        let keyring = {
            let mut keyring = keep_core::keyring::Keyring::new();
            let keypair = keep_core::keys::NostrKeypair::generate().unwrap();
            keyring
                .load_key(
                    *keypair.public_bytes(),
                    *keypair.secret_bytes(),
                    keep_core::keys::KeyType::Nostr,
                    "test".into(),
                )
                .unwrap();
            Arc::new(tokio::sync::Mutex::new(keyring))
        };
        let connects = Arc::new(RecordsConnects(Mutex::new(Vec::new())));
        let bridge = CallbackBridge {
            group: group(),
            callbacks: connects.clone(),
            mobile: Arc::clone(&mobile),
            approval_timeout: Duration::from_secs(5),
            generation: *mobile.live_generation.borrow(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            grant_scope: grant_scope(&transport, &GROUP).unwrap(),
            serving: Arc::new(AtomicBool::new(true)),
        };
        make_live(&bridge);
        let config = bunker_server_config(&mobile, secret.as_str(), Vec::new()).unwrap();
        let mut server = mobile
            .runtime
            .block_on(Server::new_with_config(
                keyring,
                None,
                None,
                std::slice::from_ref(&url),
                Some(Arc::new(bridge) as Arc<dyn ServerCallbacks>),
                config,
            ))
            .unwrap();
        let bunker = server.pubkey();
        let running = mobile.runtime.spawn(async move {
            let _ = server.run().await;
        });
        std::thread::sleep(Duration::from_millis(500));
        let app = nostr_sdk::Keys::generate();
        let client = listening(&mobile, &url, &app, bunker);
        let connect = serde_json::json!([bunker.to_hex(), secret.as_str()]);
        assert_eq!(
            error_of(mobile.runtime.block_on(ask_over_relay(
                &client, &app, bunker, "connect", "connect", connect
            ))),
            None
        );
        let (pubkey, name) = connects.0.lock().unwrap()[0].clone();
        assert_eq!(pubkey, app.public_key().to_hex());

        save_listed(&mobile, &[app.public_key()]);
        let records = BunkerHandler::new(Arc::clone(&mobile))
            .list_bunker_clients(None)
            .unwrap();
        assert_eq!(records[0].name, name);
        assert_eq!(name, format!("App {}", &pubkey[..8]));
        running.abort();
        mobile.runtime.block_on(client.disconnect());
    }

    const GROUP_C: [u8; 32] = [11; 32];

    fn group_c() -> String {
        hex::encode(GROUP_C)
    }

    fn owner_bytes(mem: &MemStorage) -> Option<Vec<u8>> {
        mem.data
            .lock()
            .unwrap()
            .get(crate::BUNKER_LEGACY_OWNER_KEY)
            .cloned()
    }

    fn plan_of(mem: &MemStorage) -> Option<crate::persistence::StoredLegacyMarks> {
        mem.data
            .lock()
            .unwrap()
            .get(crate::BUNKER_LEGACY_MARKS_KEY)
            .map(|data| serde_json::from_slice(data).unwrap())
    }

    const BOTH: LegacyBunkerMarks = LegacyBunkerMarks {
        revoke_all: true,
        rotate: true,
    };

    fn applied(accounts: &[String], failed: &[String]) -> LegacyMarkAdoption {
        LegacyMarkAdoption::Applied {
            accounts: accounts.to_vec(),
            failed: failed.to_vec(),
        }
    }

    /// Makes the owner key one that will not parse, so the owner is
    /// unreadable.
    fn owner_unreadable(mem: &MemStorage) {
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_OWNER_KEY.into(), b"not json".to_vec());
    }

    fn lists(mobile: &KeepMobile, group: &str) -> bool {
        mobile
            .nostrconnect_listings
            .lock()
            .unwrap()
            .keys()
            .any(|(g, _)| g == group)
    }

    /// Asserts `group` was revoked and rotated since `before`: no clients,
    /// grants or listings left, and new keys.
    fn assert_adopted(mobile: &KeepMobile, group: &str, before: &StoredBunkerConfig) {
        let after = config_of(&mobile.storage, group).unwrap();
        assert!(after.authorized_clients.is_empty(), "{group}");
        assert!(after.client_metadata.is_empty(), "{group}");
        assert_ne!(after.transport_secret, before.transport_secret, "{group}");
        assert_ne!(after.connect_secret, before.connect_secret, "{group}");
        assert!(after.transport_secret.is_some() && after.connect_secret.is_some());
        assert!(
            grants_of(&mobile.storage, Some(group)).is_empty(),
            "{group}"
        );
        assert!(!lists(mobile, group), "{group}");
    }

    /// Asserts `group`'s config is as `before`: keys and clients.
    fn assert_untouched(
        storage: &Arc<dyn SecureStorage>,
        group: &str,
        before: &StoredBunkerConfig,
    ) {
        let after = config_of(storage, group).unwrap();
        assert_eq!(after.transport_secret, before.transport_secret, "{group}");
        assert_eq!(after.connect_secret, before.connect_secret, "{group}");
        assert_eq!(
            after.authorized_clients, before.authorized_clients,
            "{group}"
        );
    }

    /// Seeds each of `groups` with a client, returning their configs.
    fn seed_all(mobile: &KeepMobile, groups: &[[u8; 32]]) -> Vec<(String, StoredBunkerConfig)> {
        groups
            .iter()
            .map(|g| {
                seed_account(mobile, *g, &nostr_sdk::Keys::generate().public_key());
                let hex = hex::encode(g);
                let config = config_of(&mobile.storage, &hex).unwrap();
                (hex, config)
            })
            .collect()
    }

    // An owner key that will not decrypt reads as unreadable, as one that
    // will not parse does, while an absent one is no owner.
    #[test]
    fn an_owner_key_that_will_not_decrypt_is_unreadable_and_an_absent_one_is_none() {
        let (mem, storage, mobile) = mem_mobile();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(handler.legacy_bunker_owner().unwrap(), None);
        crate::persistence::persist_group_set(&storage, crate::BUNKER_LEGACY_OWNER_KEY, &[group()])
            .unwrap();
        assert_eq!(handler.legacy_bunker_owner().unwrap(), Some(group()));
        mem.corrupt(crate::BUNKER_LEGACY_OWNER_KEY);
        assert!(matches!(
            handler.legacy_bunker_owner(),
            Err(KeepMobileError::BunkerLegacyOwnerUnreadable)
        ));
    }

    // With the owner known, the marks go to it alone: its clients, grants
    // and listings go, its keys are new, the bunker running for it stops
    // with its engine's clients revoked, and the owner is forgotten. Another
    // account is untouched.
    #[test]
    fn adopting_marks_applies_them_to_the_known_owner_alone() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, Some(GROUP));
        let b = seed_all(&mobile, &[GROUP_B]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(handler.legacy_bunker_owner().unwrap(), Some(group()));
        mobile.nostrconnect_listings.lock().unwrap().insert(
            (group(), client),
            NostrconnectListing {
                id: 7,
                state: ListingState::Unfinished,
            },
        );
        let before = config_of(&storage, &group()).unwrap();
        let (engine, permissions) = engine_knowing(&client);
        let serving = Arc::new(AtomicBool::new(true));
        handler
            .publish_server(
                String::new(),
                &engine,
                Arc::clone(&serving),
                *mobile.live_generation.borrow(),
                &group(),
                tokio::sync::oneshot::channel().0,
                None,
                "",
            )
            .unwrap();

        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[])
        );
        assert_adopted(&mobile, &group(), &before);
        assert!(!serving.load(Ordering::Acquire), "the running bunker stops");
        assert!(
            mobile
                .runtime
                .block_on(permissions.lock())
                .get_app(&client)
                .is_none(),
            "its engine no longer serves the client"
        );
        assert_untouched(&storage, &group_b(), &b[0].1);
        assert!(lists(&mobile, &group_b()));
        assert_eq!(grants_of(&storage, Some(&group_b())).len(), 1);
        assert!(owner_bytes(&mem).is_none());
        assert!(plan_of(&mem).is_none());
        assert_eq!(handler.legacy_bunker_owner().unwrap(), None);
    }

    // A bunker running for an account the marks do not go to keeps running.
    #[test]
    fn adopting_marks_leaves_a_bunker_running_for_another_account() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        write_legacy(&storage, &client, Some(GROUP));
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(handler.legacy_bunker_owner().unwrap(), Some(group()));
        let other = nostr_sdk::Keys::generate().public_key();
        let (engine, permissions) = engine_knowing(&other);
        let serving = Arc::new(AtomicBool::new(true));
        handler
            .publish_server(
                String::new(),
                &engine,
                Arc::clone(&serving),
                *mobile.live_generation.borrow(),
                &group_b(),
                tokio::sync::oneshot::channel().0,
                None,
                "",
            )
            .unwrap();
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[])
        );
        assert!(serving.load(Ordering::Acquire));
        assert!(handler.live_handler(&group_b()).is_some());
        assert!(mobile
            .runtime
            .block_on(permissions.lock())
            .get_app(&other)
            .is_some());
    }

    // A rotation alone clears the clients as a rotation does, and a revoke
    // alone gives new keys too, so the old URL stays dead.
    #[test]
    fn adopting_either_mark_renews_the_keys_and_clears_the_clients() {
        for marks in [
            LegacyBunkerMarks {
                revoke_all: false,
                rotate: true,
            },
            LegacyBunkerMarks {
                revoke_all: true,
                rotate: false,
            },
        ] {
            let (mem, storage, mobile) = mem_mobile();
            mem.hold(&[&group()]);
            let client = nostr_sdk::Keys::generate().public_key();
            write_legacy(&storage, &client, Some(GROUP));
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            assert_eq!(handler.legacy_bunker_owner().unwrap(), Some(group()));
            let before = config_of(&storage, &group()).unwrap();
            assert_eq!(
                handler.adopt_legacy_bunker_marks(marks).unwrap(),
                applied(&[group()], &[])
            );
            let after = config_of(&storage, &group()).unwrap();
            assert_ne!(after.transport_secret, before.transport_secret);
            assert_ne!(after.connect_secret, before.connect_secret);
            assert!(after.authorized_clients.is_empty(), "{marks:?}");
            assert!(grants_of(&storage, Some(&group())).is_empty(), "{marks:?}");
        }
    }

    // A stored revoke-only plan is applied as stored, whatever the call
    // names, and renews the transport key along with clearing the clients.
    #[test]
    fn adopting_a_stored_revoke_only_plan_renews_the_transport_key() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let before = seed_all(&mobile, &[GROUP]);
        crate::persistence::persist_legacy_marks(
            &storage,
            crate::BUNKER_LEGACY_MARKS_KEY,
            &crate::persistence::StoredLegacyMarks {
                revoke_all: true,
                rotate: false,
                groups: vec![group()],
            },
        )
        .unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler
                .adopt_legacy_bunker_marks(LegacyBunkerMarks::default())
                .unwrap(),
            applied(&[group()], &[])
        );
        assert_adopted(&mobile, &group(), &before[0].1);
        assert!(plan_of(&mem).is_none());
    }

    // An owner no longer held whose account still has bunker state has its
    // config, grants and listings erased in the one call, rewritten by
    // nothing and left to erase by nothing. One with no config has nothing
    // to apply.
    #[test]
    fn adopting_marks_for_an_owner_no_longer_held_erases_its_bunker_state() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        seed_all(&mobile, &[GROUP_B]);
        let key = crate::bunker_config_key(&group_b());
        let stored = mem.data.lock().unwrap().get(&key).cloned().unwrap();
        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_LEGACY_OWNER_KEY,
            &[group_b()],
        )
        .unwrap();
        assert!(!grants_of(&storage, Some(&group_b())).is_empty());
        assert!(lists(&mobile, &group_b()));
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert_ne!(mem.data.lock().unwrap().get(&key), Some(&stored));
        assert!(config_of(&storage, &group_b()).is_none());
        assert!(grants_of(&storage, Some(&group_b())).is_empty());
        assert!(!lists(&mobile, &group_b()));
        assert!(!erase_pending(&mem));
        assert!(plan_of(&mem).is_none());
        assert!(owner_bytes(&mem).is_none());

        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_LEGACY_OWNER_KEY,
            &[group_c()],
        )
        .unwrap();
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert!(config_of(&storage, &group_c()).is_none());
        assert!(!erase_pending(&mem));
        assert!(owner_bytes(&mem).is_none());
    }

    // An account in the plan whose share is gone since has its config,
    // grants and listings erased in the one call, not rewritten, and leaves
    // the plan.
    #[test]
    fn adopting_marks_for_a_planned_account_gone_since_erases_its_bunker_state() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let before = seed_all(&mobile, &[GROUP, GROUP_B]);
        assert!(!grants_of(&storage, Some(&group_b())).is_empty());
        store_plan(&storage, &[group(), group_b()]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[])
        );
        assert_adopted(&mobile, &group(), &before[0].1);
        assert!(config_of(&storage, &group_b()).is_none());
        assert!(grants_of(&storage, Some(&group_b())).is_empty());
        assert!(!lists(&mobile, &group_b()));
        assert!(!erase_pending(&mem));
        assert!(plan_of(&mem).is_none());
    }

    /// Makes the erase of `group_b()`'s bunker config fail and the list of
    /// states left to erase unreadable, or neither.
    fn erase_and_list_fail(mem: &MemStorage, fail: bool) {
        *mem.fail_deletes_before.lock().unwrap() =
            fail.then(|| crate::bunker_config_key(&group_b()));
        *mem.unreadable.lock().unwrap() = fail.then(|| crate::BUNKER_ERASE_PENDING_KEY.to_owned());
    }

    /// Asserts `group_b()` imported again starts with no client of its old
    /// config and a transport key of its own.
    fn assert_imported_afresh(
        mobile: &KeepMobile,
        storage: &Arc<dyn SecureStorage>,
        old: &StoredBunkerConfig,
    ) {
        mobile.erase_pending_before_import(&group_b()).unwrap();
        assert!(config_of(storage, &group_b()).is_none());
        load_or_create_bunker_keys(mobile, &group_b()).unwrap();
        let fresh = config_of(storage, &group_b()).unwrap();
        assert!(fresh.authorized_clients.is_empty());
        assert!(fresh.transport_secret.is_some());
        assert_ne!(fresh.transport_secret, old.transport_secret);
        assert!(grants_of(storage, Some(&group_b())).is_empty());
    }

    // An owner no longer held whose erase fails while the list of states
    // left to erase cannot be read is kept, with an error, so its config is
    // never left recorded nowhere. Once the faults pass the next call
    // erases it, and the group imported again starts afresh.
    #[test]
    fn an_owner_whose_erase_cannot_be_recorded_is_kept_until_it_erases() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let before = seed_all(&mobile, &[GROUP_B]);
        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_LEGACY_OWNER_KEY,
            &[group_b()],
        )
        .unwrap();
        let owner = owner_bytes(&mem);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        erase_and_list_fail(&mem, true);
        let result = handler.adopt_legacy_bunker_marks(BOTH);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "the record will not decrypt"),
            "{result:?}"
        );
        assert_eq!(owner_bytes(&mem), owner);
        let kept = config_of(&storage, &group_b()).unwrap();
        assert_eq!(kept.transport_secret, before[0].1.transport_secret);
        assert_eq!(kept.authorized_clients, before[0].1.authorized_clients);
        assert!(plan_of(&mem).is_none());

        erase_and_list_fail(&mem, false);
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert!(config_of(&storage, &group_b()).is_none());
        assert!(owner_bytes(&mem).is_none());
        assert_imported_afresh(&mobile, &storage, &before[0].1);
    }

    // A planned account gone since whose erase fails while the list of
    // states left to erase cannot be read stays in the plan as `failed`.
    // Once the faults pass the next call erases it, and the group imported
    // again starts afresh.
    #[test]
    fn a_planned_account_whose_erase_cannot_be_recorded_stays_until_it_erases() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let before = seed_all(&mobile, &[GROUP, GROUP_B]);
        store_plan(&storage, &[group(), group_b()]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        erase_and_list_fail(&mem, true);
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[group_b()])
        );
        assert_adopted(&mobile, &group(), &before[0].1);
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group_b()]);
        let kept = config_of(&storage, &group_b()).unwrap();
        assert_eq!(kept.transport_secret, before[1].1.transport_secret);
        assert_eq!(kept.authorized_clients, before[1].1.authorized_clients);

        erase_and_list_fail(&mem, false);
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[], &[])
        );
        assert!(plan_of(&mem).is_none());
        assert!(config_of(&storage, &group_b()).is_none());
        assert_imported_afresh(&mobile, &storage, &before[1].1);
    }

    // With the owner unreadable, every account held or set aside, the
    // legacy single share included, gets the marks.
    #[test]
    fn adopting_marks_with_the_owner_unreadable_applies_them_to_every_account() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        mem.quarantined.lock().unwrap().push(group_b());
        *mem.legacy.lock().unwrap() = Some(group_c());
        let before = seed_all(&mobile, &[GROUP, GROUP_B, GROUP_C]);
        for (g, _) in &before {
            assert!(lists(&mobile, g));
        }
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_OWNER_KEY.into(), b"[]".to_vec());
        mem.corrupt(crate::BUNKER_LEGACY_OWNER_KEY);
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group(), group_b(), group_c()], &[])
        );
        for (g, before) in &before {
            assert_adopted(&mobile, g, before);
        }
        assert!(owner_bytes(&mem).is_none());
        assert!(plan_of(&mem).is_none());
    }

    // A held group that is not a 32-byte key never enters the plan, which
    // would otherwise be stored in a form no later call can load.
    #[test]
    fn adopting_marks_with_the_owner_unreadable_leaves_out_a_malformed_group() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        *mem.legacy.lock().unwrap() = Some("ab".repeat(16));
        let before = seed_all(&mobile, &[GROUP]);
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_OWNER_KEY.into(), b"[]".to_vec());
        mem.corrupt(crate::BUNKER_LEGACY_OWNER_KEY);
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[])
        );
        for (g, before) in &before {
            assert_adopted(&mobile, g, before);
        }
        assert!(plan_of(&mem).is_none());
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
    }

    // A legacy single share reported present whose group does not read
    // fails the plan, writing nothing, rather than be skipped or guessed.
    #[test]
    fn adopting_marks_with_a_legacy_share_whose_group_does_not_read_writes_nothing() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        seed_all(&mobile, &[GROUP]);
        owner_unreadable(&mem);
        mem.legacy_unreadable.store(true, Ordering::Release);
        let before = mem.data.lock().unwrap().clone();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let result = handler.adopt_legacy_bunker_marks(BOTH);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "The legacy share's metadata cannot be read"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // With the owner unreadable and the accounts held unreadable too,
    // nothing changes.
    #[test]
    fn adopting_marks_with_neither_owner_nor_accounts_readable_changes_nothing() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        seed_all(&mobile, &[GROUP]);
        let before = mem.data.lock().unwrap().clone();
        mem.corrupt(crate::BUNKER_LEGACY_OWNER_KEY);
        mem.registry_faults.store(usize::MAX, Ordering::Release);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let result = handler.adopt_legacy_bunker_marks(BOTH);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "The share registry cannot be read"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // While the old record blocks the move, adopting returns that error and
    // changes nothing.
    #[test]
    fn adopting_marks_while_the_move_is_blocked_changes_nothing() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        seed_all(&mobile, &[GROUP_B]);
        write_legacy(
            &storage,
            &nostr_sdk::Keys::generate().public_key(),
            Some(GROUP),
        );
        mem.corrupt(crate::BUNKER_CONFIG_STORAGE_KEY);
        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_LEGACY_OWNER_KEY,
            &[group_b()],
        )
        .unwrap();
        let before = mem.data.lock().unwrap().clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            handler.adopt_legacy_bunker_marks(BOTH),
            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
        ));
        assert_eq!(*mem.data.lock().unwrap(), before);

        // A move blocked on one account holds back an owner named for
        // another as well.
        *mem.unreadable.lock().unwrap() = None;
        let mut legacy = load_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY)
            .unwrap()
            .unwrap();
        legacy.migrated_to = Some(group());
        persist_bunker_config(&storage, crate::BUNKER_CONFIG_STORAGE_KEY, &legacy).unwrap();
        mem.data
            .lock()
            .unwrap()
            .insert(bunker_key(), b"{}".to_vec());
        mem.corrupt(&bunker_key());
        let before = mem.data.lock().unwrap().clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let result = handler.adopt_legacy_bunker_marks(BOTH);
        assert!(result.is_err(), "{result:?}");
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // With no old record and no owner, or with no mark set, there is
    // nothing to apply and no state changes, and the owner is forgotten.
    #[test]
    fn adopting_marks_with_nothing_to_apply_says_so() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        seed_all(&mobile, &[GROUP]);
        let before = mem.data.lock().unwrap().clone();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert_eq!(*mem.data.lock().unwrap(), before);

        crate::persistence::persist_group_set(&storage, crate::BUNKER_LEGACY_OWNER_KEY, &[group()])
            .unwrap();
        assert_eq!(
            handler
                .adopt_legacy_bunker_marks(LegacyBunkerMarks::default())
                .unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // A write that fails for the second account leaves the first done and
    // the second in the plan. The retry finishes the second without
    // rotating the first again, and the call after has nothing to apply.
    #[test]
    fn adopting_marks_retries_only_the_accounts_whose_write_failed() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let before = seed_all(&mobile, &[GROUP, GROUP_B]);
        owner_unreadable(&mem);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::bunker_config_key(&group_b()));
        let handler = BunkerHandler::new(Arc::clone(&mobile));

        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[group_b()])
        );
        assert_adopted(&mobile, &group(), &before[0].1);
        assert_untouched(&storage, &group_b(), &before[1].1);
        assert!(lists(&mobile, &group_b()));
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group_b()]);
        assert!(owner_bytes(&mem).is_none());
        let first = config_of(&storage, &group()).unwrap();

        *mem.fail_writes_to.lock().unwrap() = None;
        assert_eq!(
            handler
                .adopt_legacy_bunker_marks(LegacyBunkerMarks::default())
                .unwrap(),
            applied(&[group_b()], &[]),
            "the plan's marks apply, whatever the call names"
        );
        assert_untouched(&storage, &group(), &first);
        assert_adopted(&mobile, &group_b(), &before[1].1);
        assert!(plan_of(&mem).is_none());
        let done = mem.data.lock().unwrap().clone();
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert_eq!(*mem.data.lock().unwrap(), done);
    }

    // An account whose config will not load stays failed and in the plan,
    // without holding back the others.
    #[test]
    fn adopting_marks_skips_past_an_account_whose_config_does_not_load() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b(), &group_c()]);
        let before = seed_all(&mobile, &[GROUP, GROUP_B, GROUP_C]);
        owner_unreadable(&mem);
        mem.corrupt(&crate::bunker_config_key(&group_b()));
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group(), group_c()], &[group_b()])
        );
        assert_adopted(&mobile, &group(), &before[0].1);
        assert_adopted(&mobile, &group_c(), &before[2].1);
        let done = [
            config_of(&storage, &group()).unwrap(),
            config_of(&storage, &group_c()).unwrap(),
        ];
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[], &[group_b()])
        );
        assert_untouched(&storage, &group(), &done[0]);
        assert_untouched(&storage, &group_c(), &done[1]);
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group_b()]);
    }

    /// Runs an adoption on `mobile` that a hook cuts short as a crash would,
    /// and returns an instance started again on the same storage.
    fn adopt_cut_short(
        mobile: &Arc<KeepMobile>,
        storage: &Arc<dyn SecureStorage>,
    ) -> Arc<KeepMobile> {
        let handler = BunkerHandler::new(Arc::clone(mobile));
        let cut_short = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handler.adopt_legacy_bunker_marks(BOTH)
        }));
        assert!(cut_short.is_err(), "the hook ran");
        Arc::new(KeepMobile::new(Arc::clone(storage)).unwrap())
    }

    // A crash once the plan is stored, before the owner is forgotten,
    // applies nothing yet, and the next call works from the plan.
    #[test]
    fn adopting_marks_cut_short_after_the_plan_is_stored_resumes_it() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let before = seed_all(&mobile, &[GROUP, GROUP_B]);
        owner_unreadable(&mem);
        *mem.before_delete.lock().unwrap() = Some((
            crate::BUNKER_LEGACY_OWNER_KEY.into(),
            Box::new(|| panic!("the process exits")),
        ));
        let mobile = adopt_cut_short(&mobile, &storage);
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group(), group_b()]);
        assert!(owner_bytes(&mem).is_some());
        for (g, config) in &before {
            assert_untouched(&storage, g, config);
        }
        mem.hold(&[&group(), &group_b(), &group_c()]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler
                .adopt_legacy_bunker_marks(LegacyBunkerMarks::default())
                .unwrap(),
            applied(&[group(), group_b()], &[]),
            "the stored plan, not the accounts held now"
        );
        assert!(config_of(&storage, &group_c()).is_none());
        assert!(owner_bytes(&mem).is_none());
        assert!(plan_of(&mem).is_none());
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
    }

    // A crash once the owner is forgotten, before any account is written,
    // leaves the plan, which the next call finishes.
    #[test]
    fn adopting_marks_cut_short_after_the_owner_is_forgotten_resumes_the_plan() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let before = seed_all(&mobile, &[GROUP]);
        owner_unreadable(&mem);
        *mem.on_delete.lock().unwrap() = Some((
            crate::BUNKER_LEGACY_OWNER_KEY.into(),
            Box::new(|| panic!("the process exits")),
        ));
        let mobile = adopt_cut_short(&mobile, &storage);
        assert!(owner_bytes(&mem).is_none());
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group()]);
        assert_untouched(&storage, &group(), &before[0].1);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[])
        );
        let after = config_of(&storage, &group()).unwrap();
        assert!(after.authorized_clients.is_empty());
        assert_ne!(after.transport_secret, before[0].1.transport_secret);
        assert!(plan_of(&mem).is_none());
    }

    // A crash in the middle of the accounts leaves those done out of the
    // plan, so the next call finishes the rest and does not rotate them
    // again. A plan update that fails after an account's write is returned,
    // and that account is applied again on the next call.
    #[test]
    fn adopting_marks_cut_short_between_accounts_finishes_only_the_rest() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let before = seed_all(&mobile, &[GROUP, GROUP_B]);
        owner_unreadable(&mem);
        *mem.on_load.lock().unwrap() = Some((
            crate::bunker_config_key(&group_b()),
            Box::new(|| panic!("the process exits")),
        ));
        let mobile = adopt_cut_short(&mobile, &storage);
        assert_adopted(&mobile, &group(), &before[0].1);
        assert_untouched(&storage, &group_b(), &before[1].1);
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group_b()]);
        let first = config_of(&storage, &group()).unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group_b()], &[])
        );
        assert_untouched(&storage, &group(), &first);
        assert_adopted(&mobile, &group_b(), &before[1].1);

        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let before = seed_all(&mobile, &[GROUP]);
        owner_unreadable(&mem);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let failing = Arc::clone(&mem);
        *mem.on_load.lock().unwrap() = Some((
            bunker_key(),
            Box::new(move || {
                *failing.fail_deletes_before.lock().unwrap() =
                    Some(crate::BUNKER_LEGACY_MARKS_KEY.into());
            }),
        ));
        assert!(handler.adopt_legacy_bunker_marks(BOTH).is_err());
        assert_adopted(&mobile, &group(), &before[0].1);
        assert_eq!(plan_of(&mem).unwrap().groups, vec![group()]);
        let first = config_of(&storage, &group()).unwrap();
        *mem.fail_deletes_before.lock().unwrap() = None;
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[])
        );
        assert_ne!(
            config_of(&storage, &group()).unwrap().transport_secret,
            first.transport_secret
        );
        assert!(plan_of(&mem).is_none());
    }

    fn bad_plans() -> [Vec<u8>; 2] {
        [
            b"not json".to_vec(),
            serde_json::to_vec(&serde_json::json!({
                "revoke_all": false, "rotate": false, "groups": ["AB".repeat(32)]
            }))
            .unwrap(),
        ]
    }

    // A plan that does not load is replaced by both marks over every
    // account held or set aside, the legacy single share included, which
    // are then applied. While the accounts held cannot be read it is left
    // as it is.
    #[test]
    fn adopting_marks_with_a_plan_that_does_not_load_widens_it_to_every_account() {
        for bad in bad_plans() {
            let (mem, _storage, mobile) = mem_mobile();
            mem.hold(&[&group()]);
            mem.quarantined.lock().unwrap().push(group_b());
            *mem.legacy.lock().unwrap() = Some(group_c());
            let before = seed_all(&mobile, &[GROUP, GROUP_B, GROUP_C]);
            mem.data
                .lock()
                .unwrap()
                .insert(crate::BUNKER_LEGACY_MARKS_KEY.into(), bad.clone());
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            assert_eq!(
                handler
                    .adopt_legacy_bunker_marks(LegacyBunkerMarks::default())
                    .unwrap(),
                applied(&[group(), group_b(), group_c()], &[])
            );
            for (g, before) in &before {
                assert_adopted(&mobile, g, before);
            }
            assert!(plan_of(&mem).is_none());

            let (mem, _storage, mobile) = mem_mobile();
            mem.hold(&[&group()]);
            seed_all(&mobile, &[GROUP]);
            mem.data
                .lock()
                .unwrap()
                .insert(crate::BUNKER_LEGACY_MARKS_KEY.into(), bad.clone());
            mem.registry_faults.store(usize::MAX, Ordering::Release);
            let before = mem.data.lock().unwrap().clone();
            let handler = BunkerHandler::new(Arc::clone(&mobile));
            let result = handler.adopt_legacy_bunker_marks(BOTH);
            assert!(
                matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "The share registry cannot be read"),
                "{result:?}"
            );
            assert_eq!(*mem.data.lock().unwrap(), before);

            mem.registry_faults.store(0, Ordering::Release);
            mem.corrupt(crate::BUNKER_LEGACY_MARKS_KEY);
            let result = handler.adopt_legacy_bunker_marks(BOTH);
            assert!(
                matches!(&result, Err(KeepMobileError::BunkerLegacyMarksUnreadable)),
                "{result:?}"
            );
            assert_eq!(*mem.data.lock().unwrap(), before);
        }
    }

    /// A node live on a held, active account with its bunker turned on,
    /// with `group_b()` held too, returning the node's group.
    fn startable(mem: &MemStorage, mobile: &KeepMobile) -> String {
        let node_group = install_node(mobile);
        mem.hold(&[&node_group, &group_b()]);
        mem.set_active_share_key(Some(node_group.clone())).unwrap();
        save_listed(mobile, &[]);
        node_group
    }

    fn store_plan(storage: &Arc<dyn SecureStorage>, groups: &[String]) {
        crate::persistence::persist_legacy_marks(
            storage,
            crate::BUNKER_LEGACY_MARKS_KEY,
            &crate::persistence::StoredLegacyMarks {
                revoke_all: true,
                rotate: true,
                groups: groups.to_vec(),
            },
        )
        .unwrap();
    }

    fn start(handler: &BunkerHandler) -> Result<(), KeepMobileError> {
        handler.start_bunker(
            vec!["wss://relay.example".into()],
            Arc::new(RecordsConnects(Mutex::new(Vec::new()))),
            None,
        )
    }

    fn check(
        handler: &BunkerHandler,
        account: Option<&str>,
    ) -> Result<Option<String>, KeepMobileError> {
        handler
            .mobile
            .runtime
            .block_on(handler.check_start_account(account))
    }

    // A start of an account the plan names is refused, named or not, and a
    // start of one it does not name is not.
    #[test]
    fn a_start_of_an_account_with_marks_pending_is_refused() {
        let (mem, storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        store_plan(&storage, &[group_b(), node_group.clone()]);
        let result = start(&handler);
        assert!(
            matches!(result, Err(KeepMobileError::BunkerLegacyMarksPending)),
            "{result:?}"
        );
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
        assert!(matches!(
            check(&handler, Some(&node_group)),
            Err(KeepMobileError::BunkerLegacyMarksPending)
        ));

        store_plan(&storage, &[group_b()]);
        assert_eq!(check(&handler, None).unwrap(), Some(node_group.clone()));
        assert_eq!(
            check(&handler, Some(&node_group)).unwrap(),
            Some(node_group)
        );
    }

    // While the plan does not load every start is refused, and once an
    // adoption widens and finishes it the start goes ahead.
    #[test]
    fn a_start_is_refused_while_the_plan_does_not_load() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_MARKS_KEY.into(), b"not json".to_vec());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let result = start(&handler);
        assert!(
            matches!(result, Err(KeepMobileError::BunkerLegacyMarksPending)),
            "{result:?}"
        );
        let mut both = vec![node_group.clone(), group_b()];
        both.sort();
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&both, &[])
        );
        assert_eq!(check(&handler, None).unwrap(), Some(node_group));
    }

    // After an account's write fails its start is refused, and once a
    // retry applies the marks it goes ahead.
    #[test]
    fn a_start_after_a_failed_adoption_waits_for_the_retry() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        owner_unreadable(&mem);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::bunker_config_key(&node_group));
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group_b()], std::slice::from_ref(&node_group))
        );
        assert!(matches!(
            check(&handler, None),
            Err(KeepMobileError::BunkerLegacyMarksPending)
        ));
        *mem.fail_writes_to.lock().unwrap() = None;
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(std::slice::from_ref(&node_group), &[])
        );
        assert_eq!(check(&handler, None).unwrap(), Some(node_group));
    }

    // A share deleted after the plan named it, which erases its config,
    // leaves the plan with nothing written: no config comes back for it.
    #[test]
    fn adopting_marks_for_a_share_deleted_since_the_plan_writes_nothing_for_it() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        seed_all(&mobile, &[GROUP, GROUP_B]);
        owner_unreadable(&mem);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::bunker_config_key(&group_b()));
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[group()], &[group_b()])
        );
        *mem.fail_writes_to.lock().unwrap() = None;
        mobile.delete_share_by_key(group_b()).unwrap();
        assert!(config_of(&storage, &group_b()).is_none());
        let first = config_of(&storage, &group()).unwrap();

        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&[], &[])
        );
        assert!(config_of(&storage, &group_b()).is_none());
        assert_untouched(&storage, &group(), &first);
        assert!(plan_of(&mem).is_none());
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
    }

    // An owner no longer held whose config will not load has that config
    // erased in the one call, as it is deleted unread.
    #[test]
    fn adopting_marks_for_an_owner_gone_with_an_unreadable_config_erases_it() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        let key = crate::bunker_config_key(&group_b());
        mem.data.lock().unwrap().insert(key.clone(), b"{}".to_vec());
        mem.corrupt(&key);
        crate::persistence::persist_group_set(
            &storage,
            crate::BUNKER_LEGACY_OWNER_KEY,
            &[group_b()],
        )
        .unwrap();
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            LegacyMarkAdoption::NothingToApply
        );
        assert!(!mem.data.lock().unwrap().contains_key(&key));
        assert!(!erase_pending(&mem));
        assert!(plan_of(&mem).is_none());
        assert!(owner_bytes(&mem).is_none());
    }

    // A plan that will not load, as on a passing keystore fault, refuses
    // the start and makes adoption fail as unreadable, writing nothing over
    // it. Once the fault passes the plan as stored is finished, not widened.
    #[test]
    fn a_plan_that_will_not_load_is_not_widened() {
        let (mem, storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        let other = config_of(&storage, &group_b());
        store_plan(&storage, std::slice::from_ref(&node_group));
        mem.corrupt(crate::BUNKER_LEGACY_MARKS_KEY);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let result = start(&handler);
        assert!(
            matches!(result, Err(KeepMobileError::BunkerLegacyMarksUnreadable)),
            "{result:?}"
        );
        assert!(matches!(
            check(&handler, Some(&node_group)),
            Err(KeepMobileError::BunkerLegacyMarksUnreadable)
        ));
        let before = mem.data.lock().unwrap().clone();
        let result = handler.adopt_legacy_bunker_marks(BOTH);
        assert!(
            matches!(&result, Err(KeepMobileError::BunkerLegacyMarksUnreadable)),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);

        *mem.unreadable.lock().unwrap() = None;
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(std::slice::from_ref(&node_group), &[])
        );
        assert_eq!(config_of(&storage, &group_b()).is_some(), other.is_some());
        assert!(plan_of(&mem).is_none());
        assert_eq!(check(&handler, None).unwrap(), Some(node_group));
    }

    // The reset refuses, writing nothing, when no plan is stored and when
    // the plan loads, which adoption finishes instead.
    #[test]
    fn resetting_marks_refuses_with_no_plan_or_one_that_loads() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        seed_all(&mobile, &[GROUP]);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let before = mem.data.lock().unwrap().clone();
        assert!(matches!(
            handler.reset_unreadable_legacy_marks(),
            Err(KeepMobileError::StorageNotFound)
        ));
        assert_eq!(*mem.data.lock().unwrap(), before);

        store_plan(&storage, &[group()]);
        let before = mem.data.lock().unwrap().clone();
        assert!(matches!(
            handler.reset_unreadable_legacy_marks(),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // A plan that never loads refuses every start and fails every
    // adoption. The reset replaces it with both marks over every account
    // held, applies them, and the start goes ahead.
    #[test]
    fn resetting_a_plan_that_never_loads_applies_both_marks_to_every_account() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        let mut node_bytes = [0u8; 32];
        node_bytes.copy_from_slice(&hex::decode(&node_group).unwrap());
        let before = seed_all(&mobile, &[node_bytes, GROUP_B]);
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_MARKS_KEY.into(), b"{}".to_vec());
        mem.corrupt(crate::BUNKER_LEGACY_MARKS_KEY);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            start(&handler),
            Err(KeepMobileError::BunkerLegacyMarksUnreadable)
        ));
        assert!(matches!(
            handler.adopt_legacy_bunker_marks(BOTH),
            Err(KeepMobileError::BunkerLegacyMarksUnreadable)
        ));

        // The platform's write encrypts afresh, so the record it replaces
        // loads again.
        let weak = Arc::downgrade(&mem);
        *mem.on_write.lock().unwrap() = Some(Box::new(move || {
            if let Some(mem) = weak.upgrade() {
                let mut unreadable = mem.unreadable.lock().unwrap();
                if unreadable.as_deref() == Some(crate::BUNKER_LEGACY_MARKS_KEY) {
                    *unreadable = None;
                }
            }
        }));
        let mut both = vec![node_group.clone(), group_b()];
        both.sort();
        assert_eq!(
            handler.reset_unreadable_legacy_marks().unwrap(),
            applied(&both, &[])
        );
        for (group, config) in &before {
            assert_adopted(&mobile, group, config);
        }
        assert!(plan_of(&mem).is_none());
        assert_eq!(check(&handler, None).unwrap(), Some(node_group));
    }

    // The reset refuses, writing nothing, when the accounts held cannot be
    // read, as it cannot say which accounts to revoke.
    #[test]
    fn resetting_marks_refuses_while_the_accounts_held_cannot_be_read() {
        let (mem, _storage, mobile) = mem_mobile();
        mem.hold(&[&group()]);
        seed_all(&mobile, &[GROUP]);
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_MARKS_KEY.into(), b"not json".to_vec());
        mem.legacy_unreadable.store(true, Ordering::Release);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let before = mem.data.lock().unwrap().clone();
        let result = handler.reset_unreadable_legacy_marks();
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "The legacy share's metadata cannot be read"),
            "{result:?}"
        );
        assert_eq!(*mem.data.lock().unwrap(), before);
    }

    // A plan that does not parse with a legacy single share whose group
    // never reads cannot be widened, and every start is refused, by the
    // shares held not reading before the plan is reached. Deleting
    // that share, the way out the app already has, lets adoption widen and
    // finish the plan, and the start goes ahead.
    #[test]
    fn deleting_an_unreadable_legacy_share_unblocks_a_plan_that_does_not_parse() {
        let (mem, _storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        mem.data
            .lock()
            .unwrap()
            .insert(crate::BUNKER_LEGACY_MARKS_KEY.into(), b"not json".to_vec());
        mem.legacy_unreadable.store(true, Ordering::Release);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        // Refused before the plan is read: the shares held do not read.
        let result = start(&handler);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "The legacy share's metadata cannot be read"),
            "{result:?}"
        );
        assert!(matches!(
            handler.adopt_legacy_bunker_marks(BOTH),
            Err(KeepMobileError::StorageError { .. })
        ));

        let node = mobile
            .runtime
            .block_on(async { mobile.node.write().await.take() });
        mobile.delete_share().unwrap();
        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = node });

        let mut both = vec![node_group.clone(), group_b()];
        both.sort();
        assert_eq!(
            handler.adopt_legacy_bunker_marks(BOTH).unwrap(),
            applied(&both, &[])
        );
        assert_eq!(check(&handler, None).unwrap(), Some(node_group));
    }

    // A node installed after the start checked its account, with none
    // named, is checked again where the start reads it, and a plan naming
    // its group refuses the start there.
    #[test]
    fn a_node_installed_after_the_check_is_refused_while_its_marks_are_pending() {
        let (mem, storage, mobile) = mem_mobile();
        let node_group = startable(&mem, &mobile);
        let node = mobile
            .runtime
            .block_on(async { mobile.node.write().await.take() });
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert_eq!(check(&handler, None).unwrap(), None);
        mobile
            .stage_certificate_pin("relay.example".into(), hex::encode([1u8; 32]))
            .unwrap();
        store_plan(&storage, std::slice::from_ref(&node_group));
        let installing = Arc::clone(&mobile);
        *mem.on_load.lock().unwrap() = Some((
            crate::PROXY_CONFIG_STORAGE_KEY.into(),
            Box::new(move || *installing.node.try_write().unwrap() = node),
        ));
        let result = start(&handler);
        assert!(
            mem.on_load.lock().unwrap().is_none(),
            "the node was installed"
        );
        assert!(
            matches!(result, Err(KeepMobileError::BunkerLegacyMarksPending)),
            "{result:?}"
        );
        assert!(handler.live_handler(&node_group).is_none());
    }

    struct RecordsLogs(Mutex<Vec<BunkerLogEvent>>);
    impl BunkerCallbacks for RecordsLogs {
        fn on_log(&self, event: BunkerLogEvent) {
            self.0.lock().unwrap().push(event);
        }
        fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
            BunkerApprovalResult {
                approved: false,
                remember: BunkerRememberDuration::JustThisTime,
            }
        }
        fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
    }

    /// A node live on an active account with `clients` listed and
    /// remembered, and a proxy config that will not parse, which refuses a
    /// start right after it applied the revokes owed. Returns the group and
    /// the first two clients.
    fn owing(
        mem: &MemStorage,
        mobile: &KeepMobile,
        clients: &[PublicKey],
    ) -> (String, PublicKey, PublicKey) {
        let node_group = startable(mem, mobile);
        save_listed(mobile, clients);
        let (transport, _) = load_or_create_bunker_keys(mobile, &node_group).unwrap();
        let group_bytes: [u8; 32] = hex::decode(&node_group).unwrap().try_into().unwrap();
        mobile
            .persist_bunker_permissions(
                &node_group,
                clients.iter().map(remembered).collect(),
                &grant_scope(&transport, &group_bytes).unwrap(),
                || true,
            )
            .unwrap();
        mem.data
            .lock()
            .unwrap()
            .insert(crate::PROXY_CONFIG_STORAGE_KEY.into(), b"not json".to_vec());
        (node_group, clients[0], clients[1])
    }

    fn two_clients() -> [PublicKey; 2] {
        [
            nostr_sdk::Keys::generate().public_key(),
            nostr_sdk::Keys::generate().public_key(),
        ]
    }

    /// Starts `handler`, `Ok` once the start got past the revokes owed to
    /// the proxy config `owing` left, with the events it sent.
    fn start_past_owed(
        handler: &BunkerHandler,
    ) -> (Result<(), KeepMobileError>, Vec<BunkerLogEvent>) {
        let logs = Arc::new(RecordsLogs(Mutex::new(Vec::new())));
        let result = match handler.start_bunker(
            vec!["wss://relay.example".into()],
            Arc::clone(&logs) as Arc<dyn BunkerCallbacks>,
            None,
        ) {
            Err(KeepMobileError::StorageError { msg }) if msg.contains("proxy config") => Ok(()),
            Ok(()) => panic!("a start with no readable proxy config served"),
            Err(e) => Err(e),
        };
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
        let logs = std::mem::take(&mut *logs.0.lock().unwrap());
        (result, logs)
    }

    fn owed_record(storage: &Arc<dyn SecureStorage>) -> BTreeMap<String, RevokeTargets> {
        crate::persistence::load_revoke_targets(storage, crate::BUNKER_REVOKE_PENDING_KEY)
            .unwrap()
            .unwrap()
    }

    fn store_owed(storage: &Arc<dyn SecureStorage>, owed: &[(&str, RevokeTargets)]) {
        crate::persistence::persist_revoke_targets(
            storage,
            crate::BUNKER_REVOKE_PENDING_KEY,
            &owed
                .iter()
                .map(|(group, targets)| (group.to_string(), targets.clone()))
                .collect(),
        )
        .unwrap();
    }

    fn clients(of: &[&PublicKey]) -> RevokeTargets {
        RevokeTargets::Clients(of.iter().map(|c| c.to_hex()).collect())
    }

    fn listed_on(storage: &Arc<dyn SecureStorage>, group: &str) -> Vec<String> {
        config_of(storage, group).unwrap().authorized_clients
    }

    // A single revoke that fails is retried at the next start for that
    // client only. The other client stays listed with its grant, and the
    // keys are not rotated.
    #[test]
    fn a_failed_revoke_is_retried_for_that_client_only_at_the_next_start() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        *mem.fail_writes_to.lock().unwrap() = Some(crate::bunker_config_key(&group));
        assert!(handler.revoke_client(a.to_hex(), None).is_err());
        *mem.fail_writes_to.lock().unwrap() = None;
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group.clone(), clients(&[&a]))])
        );
        assert_eq!(listed_on(&storage, &group), vec![a.to_hex(), b.to_hex()]);
        let transport = config_of(&storage, &group).unwrap().transport_secret;

        let (result, logs) = start_past_owed(&handler);
        result.unwrap();
        assert!(logs.is_empty());
        assert_eq!(listed_on(&storage, &group), vec![b.to_hex()]);
        assert_eq!(grants_of(&storage, Some(&group)), vec![b.to_hex()]);
        assert_eq!(
            config_of(&storage, &group).unwrap().transport_secret,
            transport
        );
        assert!(owed_record(&storage).is_empty());
    }

    // A revoke recorded and then lost to a crash before it ran is applied
    // by the next start.
    #[test]
    fn a_revoke_recorded_but_never_run_is_applied_at_the_next_start() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        // Written as `write_revoke_ahead` writes it, with no revoke after.
        store_owed(&storage, &[(&group, clients(&[&a]))]);
        let (result, logs) = start_past_owed(&BunkerHandler::new(Arc::clone(&mobile)));
        result.unwrap();
        assert!(logs.is_empty());
        assert_eq!(listed_on(&storage, &group), vec![b.to_hex()]);
        assert!(owed_record(&storage).is_empty());
    }

    // A retry that fails again rotates the keys and revokes every client,
    // reports each client that cut off other than the one revoked, and
    // clears what was owed.
    #[test]
    fn a_retry_that_fails_again_revokes_every_client_and_reports_them() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        store_owed(&storage, &[(&group, clients(&[&a]))]);
        let transport = config_of(&storage, &group).unwrap().transport_secret;
        *mem.fail_next_writes_to.lock().unwrap() = Some((crate::bunker_config_key(&group), 1));

        let (result, logs) = start_past_owed(&BunkerHandler::new(Arc::clone(&mobile)));
        result.unwrap();
        assert_eq!(
            mem.fail_next_writes_to.lock().unwrap().as_ref().unwrap().1,
            0,
            "the targeted retry failed"
        );
        let cut_off: Vec<String> = logs.iter().map(|e| e.app.clone()).collect();
        assert_eq!(cut_off, vec![b.to_hex()]);
        assert!(logs
            .iter()
            .all(|e| e.action == REVOKED_FOR_OWED_REVOKE && !e.success));
        let stored = config_of(&storage, &group).unwrap();
        assert!(stored.authorized_clients.is_empty());
        assert_ne!(stored.transport_secret, transport, "rotated");
        assert!(grants_of(&storage, Some(&group)).is_empty());
        assert!(owed_record(&storage).is_empty());
    }

    // When revoking every client fails too, the start fails and the revoke
    // stays owed.
    #[test]
    fn a_failed_escalation_fails_the_start_and_keeps_the_record() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        store_owed(&storage, &[(&group, clients(&[&a]))]);
        *mem.fail_writes_to.lock().unwrap() = Some(crate::bunker_config_key(&group));
        let (result, logs) = start_past_owed(&BunkerHandler::new(Arc::clone(&mobile)));
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg == "write failed"),
            "{result:?}"
        );
        assert!(logs.is_empty());
        *mem.fail_writes_to.lock().unwrap() = None;
        assert_eq!(listed_on(&storage, &group), vec![a.to_hex(), b.to_hex()]);
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group, clients(&[&a]))])
        );
    }

    // A revoke recorded while a start applies what was owed is left for its
    // own call to settle, not cleared by that start.
    #[test]
    fn a_revoke_recorded_during_a_start_is_not_cleared_by_it() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, _) = owing(&mem, &mobile, &two_clients());
        store_owed(&storage, &[(&group, clients(&[&a]))]);
        let c = nostr_sdk::Keys::generate().public_key();
        let fired = AtomicBool::new(false);
        let (landing, data, recorded) = (Arc::clone(&mobile), Arc::clone(&mem), group.clone());
        // As `write_revoke_ahead` would, on the first write the retry makes.
        *mem.on_write.lock().unwrap() = Some(Box::new(move || {
            if fired.swap(true, Ordering::AcqRel) {
                return;
            }
            landing.revoke_retries().advance(&recorded);
            let owed = BTreeMap::from([(recorded.clone(), clients(&[&a, &c]))]);
            data.data.lock().unwrap().insert(
                crate::BUNKER_REVOKE_PENDING_KEY.into(),
                serde_json::to_vec(&owed).unwrap(),
            );
        }));
        let (result, _) = start_past_owed(&BunkerHandler::new(Arc::clone(&mobile)));
        *mem.on_write.lock().unwrap() = None;
        result.unwrap();
        assert!(!listed_on(&storage, &group).contains(&a.to_hex()));
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group, clients(&[&a, &c]))])
        );
    }

    // A revoke whose record could not be written and that then failed is
    // held for this process, and the next start applies it.
    #[test]
    fn an_unsaved_failed_revoke_is_applied_at_the_next_start() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        mem.fail_every_write.store(true, Ordering::Release);
        assert!(handler.revoke_client(a.to_hex(), None).is_err());
        mem.fail_every_write.store(false, Ordering::Release);
        assert!(
            owed_record(&storage).is_empty(),
            "the record did not take it"
        );
        assert_eq!(listed_on(&storage, &group), vec![a.to_hex(), b.to_hex()]);

        let (result, _) = start_past_owed(&handler);
        result.unwrap();
        assert_eq!(listed_on(&storage, &group), vec![b.to_hex()]);
        assert!(mobile.owed_revokes(&group).unwrap().0.is_none());
    }

    // A record that will not load or parse refuses every start, writing
    // nothing, and the reset replaces it with a revoke of every client of
    // every account, which the next start applies.
    #[test]
    fn an_unreadable_record_refuses_the_start_until_reset() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, _, _) = owing(&mem, &mobile, &two_clients());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        assert!(matches!(
            handler.reset_unreadable_bunker_revokes(),
            Err(KeepMobileError::StorageNotFound)
        ));
        let key = crate::BUNKER_REVOKE_PENDING_KEY;
        mem.data
            .lock()
            .unwrap()
            .insert(key.into(), b"not json".to_vec());
        for unreadable in [true, false] {
            *mem.unreadable.lock().unwrap() = unreadable.then(|| key.to_owned());
            let data = mem.data.lock().unwrap().clone();
            let (result, _) = start_past_owed(&handler);
            assert!(
                matches!(&result, Err(KeepMobileError::BunkerRevokesUnreadable)),
                "{result:?}"
            );
            assert_eq!(*mem.data.lock().unwrap(), data, "a refused start writes");
        }

        handler.reset_unreadable_bunker_revokes().unwrap();
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([
                (group.clone(), RevokeTargets::All),
                (group_b(), RevokeTargets::All)
            ])
        );
        assert!(matches!(
            handler.reset_unreadable_bunker_revokes(),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        let (result, _) = start_past_owed(&handler);
        result.unwrap();
        assert!(listed_on(&storage, &group).is_empty());
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group_b(), RevokeTargets::All)])
        );
    }

    // Erasing an account's bunker state drops the revokes it was owed, in
    // the record and in this process, and leaves other accounts' alone.
    #[test]
    fn erasing_an_account_drops_its_owed_revokes() {
        let (mem, storage, mobile) = mem_mobile();
        mem.hold(&[&group(), &group_b()]);
        let client = nostr_sdk::Keys::generate().public_key();
        seed_account(&mobile, GROUP_B, &client);
        store_owed(
            &storage,
            &[
                (&group(), clients(&[&client])),
                (&group_b(), RevokeTargets::All),
            ],
        );
        mobile
            .revoke_retries()
            .hold(&group_b(), &clients(&[&client]));
        mobile.delete_share_by_key(group_b()).unwrap();
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group(), clients(&[&client]))])
        );
        assert!(mobile.owed_revokes(&group_b()).unwrap().0.is_none());
    }

    // A share delete whose config delete fails keeps the account, its old
    // keys and the revoke it is owed, which the next start applies.
    #[test]
    fn a_share_delete_that_fails_keeps_the_revokes_owed() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let key = crate::bunker_config_key(&group);
        *mem.fail_writes_to.lock().unwrap() = Some(key.clone());
        assert!(handler.revoke_client(a.to_hex(), None).is_err());
        *mem.fail_writes_to.lock().unwrap() = None;

        let node = mobile.runtime.block_on(mobile.node.read()).clone();
        *mem.fail_deletes_before.lock().unwrap() = Some(key);
        assert!(mobile.delete_share_by_key(group.clone()).is_err());
        *mem.fail_deletes_before.lock().unwrap() = None;
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group.clone(), clients(&[&a]))])
        );
        assert!(mobile.owed_revokes(&group).unwrap().0.is_some());

        // The delete tore the node down, and the app starts it again on the
        // share it kept.
        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = node });
        let (result, _) = start_past_owed(&handler);
        result.unwrap();
        assert_eq!(listed_on(&storage, &group), vec![b.to_hex()]);
        assert!(owed_record(&storage).is_empty());
    }

    // A revoke that lands leaves nothing owed, single or of every client,
    // and takes only its own target out of what an earlier one left.
    #[test]
    fn a_revoke_that_lands_leaves_no_record() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        handler.revoke_client(a.to_hex(), None).unwrap();
        assert!(!mem
            .data
            .lock()
            .unwrap()
            .contains_key(crate::BUNKER_REVOKE_PENDING_KEY));
        store_owed(&storage, &[(&group, clients(&[&a]))]);
        handler.revoke_client(b.to_hex(), None).unwrap();
        assert_eq!(
            owed_record(&storage),
            BTreeMap::from([(group.clone(), clients(&[&a]))])
        );
        handler.revoke_all_clients(None).unwrap();
        assert!(!mem
            .data
            .lock()
            .unwrap()
            .contains_key(crate::BUNKER_REVOKE_PENDING_KEY));
    }

    // A revoke made while a start is in flight is recorded before it waits
    // on that start, so the start applies it before it gets any further.
    #[test]
    fn a_revoke_waiting_on_a_start_is_applied_by_that_start() {
        let (mem, storage, mobile) = mem_mobile();
        let (group, a, b) = owing(&mem, &mobile, &two_clients());
        let seen_at_proxy = Arc::new(Mutex::new(None));
        let (seen, reading) = (Arc::clone(&seen_at_proxy), Arc::clone(&storage));
        let listed_group = group.clone();
        *mem.on_load.lock().unwrap() = Some((
            crate::PROXY_CONFIG_STORAGE_KEY.into(),
            Box::new(move || {
                *seen.lock().unwrap() = Some(listed_on(&reading, &listed_group));
            }),
        ));
        let node = mobile.runtime.block_on(mobile.node.write());
        std::thread::scope(|scope| {
            let starter = BunkerHandler::new(Arc::clone(&mobile));
            let start = scope.spawn(move || start_past_owed(&starter).0);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while mobile.bunker_start_lock.try_lock().is_ok() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the start never began"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            let revoker = BunkerHandler::new(Arc::clone(&mobile));
            let revoke = scope.spawn(move || revoker.revoke_client(a.to_hex(), None));
            while owed_record(&storage).is_empty() {
                assert!(std::time::Instant::now() < deadline, "never recorded");
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!revoke.is_finished(), "the revoke waits on the start");
            drop(node);
            start.join().unwrap().unwrap();
            revoke.join().unwrap().unwrap();
        });
        assert_eq!(
            seen_at_proxy.lock().unwrap().clone(),
            Some(vec![b.to_hex()]),
            "the start applied the revoke before it read the proxy"
        );
        assert_eq!(listed_on(&storage, &group), vec![b.to_hex()]);
        assert!(owed_record(&storage).is_empty());
    }
}
