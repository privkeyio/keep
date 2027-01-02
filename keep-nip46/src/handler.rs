// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ::base64::Engine;
use nostr_sdk::prelude::*;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use keep_core::error::{CryptoError, KeepError, Result};
use keep_core::keyring::Keyring;

use crate::audit::{AuditAction, AuditEntry, AuditLog};
use crate::frost_signer::{FrostSigner, NetworkFrostSigner};
use crate::permissions::{
    AppPermission, ApprovalDecision, Permission, PermissionDuration, PermissionManager,
};
use crate::rate_limit::{RateLimitConfig, RateLimiter};
use crate::types::{
    ApprovalRequest, ApprovalResult, ClientListing, ConnectAuthorization, HttpAuthDetails,
    LogEvent, PairingCommit, RememberDuration, ServerCallbacks, GRANT_NOT_SAVED, NIP98_HTTP_AUTH,
    NIP98_MAX_REMEMBER_SECS,
};

/// Max displayed length of a NIP-98 `u`/`method` value. A kilobyte-scale tag
/// would push the approve/deny controls off-screen (layout DoS) and bury the
/// real request; legitimate HTTP-auth targets are far shorter than this.
const NIP98_DISPLAY_MAX: usize = 512;

/// Cap for the event-content preview shown in a sign-approval prompt. Longer
/// than a URL/method since content is free-form, but still bounded so a huge
/// content cannot push the approve/reject line off-screen.
const CONTENT_PREVIEW_MAX: usize = 256;

/// Cap for the client-declared app name shown in an approval prompt. App names
/// are short labels; a longer one is truncated so it cannot bury the prompt.
const APP_NAME_DISPLAY_MAX: usize = 64;

/// Cap for the NIP-46 method shown in an approval prompt. Method names are short
/// identifiers (`sign_event`, `nip44_encrypt`, ...), so this is generous.
const METHOD_DISPLAY_MAX: usize = 32;

/// Neutralize an attacker-controlled string before it reaches an approval
/// prompt. The value (a NIP-98 `u`/`method` tag, or the content of an event to
/// be signed) is fully attacker-controlled, so strip the characters that let it
/// read as different (trusted) text or inject extra lines: bidi
/// overrides/isolates, zero-width and BOM code points, and every control
/// character (newlines and tabs included). Then truncate to `max` so an
/// oversized value cannot hide the rest of the prompt. Applied at this single
/// choke point so every surface (CLI/desktop/mobile/web) inherits it; callers
/// pass a per-surface `max` (a short cap for a URL/method, a longer one for a
/// content preview).
pub fn sanitize_prompt_field(value: &str, max: usize) -> String {
    let mut out: String = value
        .chars()
        .filter(|c| {
            // Explicit bidi/format/zero-width code points that are NOT in the
            // `Cc` control category `is_control()` covers: line/paragraph
            // separators (Zl/Zp) and the Arabic letter mark (Cf bidi control).
            !matches!(c,
                '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
            ) && !c.is_control()
        })
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max).collect::<String>() + "...";
    }
    out
}

/// Extract the NIP-98 (kind 27235) HTTP-auth target from a sign request so the
/// approval prompt can show the `u`/method the signature will authenticate.
/// Returns `None` for every other kind. A 27235 event that omits `u` or
/// `method` still returns `Some` with the missing field as `None`: the prompt
/// must surface a malformed HTTP-auth request, not silently drop it. The `u`
/// and `method` values are sanitized (see [`sanitize_prompt_field`]) since
/// they are attacker-controlled and land directly in a signing-approval prompt.
fn nip98_http_auth(event: &UnsignedEvent) -> Option<HttpAuthDetails> {
    if event.kind != NIP98_HTTP_AUTH {
        return None;
    }
    let mut url = None;
    let mut method = None;
    // An empty or all-stripped value collapses to `None` so every surface shows
    // its "unspecified" fallback rather than a blank.
    let sanitized = |slice: &[String]| {
        slice
            .get(1)
            .map(|v| sanitize_prompt_field(v, NIP98_DISPLAY_MAX))
            .filter(|s| !s.is_empty())
    };
    for tag in event.tags.iter() {
        let slice = tag.as_slice();
        match slice.first().map(String::as_str) {
            Some("u") if url.is_none() => url = sanitized(slice),
            Some("method") if method.is_none() => method = sanitized(slice),
            _ => {}
        }
    }
    Some(HttpAuthDetails { url, method })
}

/// A verifier may read any occurrence of a repeated `u` or `method` tag, so an
/// event carrying two would authenticate a target the prompt never showed.
pub(crate) const NIP98_AMBIGUOUS_TARGET: &str =
    "NIP-98 event must have at most one u tag and one method tag";

fn reject_ambiguous_nip98(event: &UnsignedEvent) -> Result<()> {
    if event.kind != NIP98_HTTP_AUTH {
        return Ok(());
    }
    for name in ["u", "method"] {
        let count = event
            .tags
            .iter()
            .filter(|t| {
                t.as_slice()
                    .first()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
            .count();
        if count > 1 {
            return Err(KeepError::InvalidInput(NIP98_AMBIGUOUS_TARGET.into()));
        }
    }
    Ok(())
}

fn clamp_nip98_remember(remember: RememberDuration) -> RememberDuration {
    match remember.as_seconds() {
        None if remember == RememberDuration::JustThisTime => RememberDuration::JustThisTime,
        None => RememberDuration::TenMinutes,
        Some(secs) if secs <= NIP98_MAX_REMEMBER_SECS => remember,
        Some(_) => RememberDuration::TenMinutes,
    }
}

/// The request's event rebuilt for the key that signs it. The request carries
/// the bunker's transport pubkey, which differs from the signing key whenever
/// a transport secret is set or the signer is a FROST group, and an event
/// signed as-is would not verify.
fn event_for_signer(
    pubkey: PublicKey,
    unsigned: &UnsignedEvent,
) -> Result<(UnsignedEvent, EventId)> {
    let mut frost_event = UnsignedEvent::new(
        pubkey,
        unsigned.created_at,
        unsigned.kind,
        unsigned.tags.clone(),
        unsigned.content.clone(),
    );
    frost_event.ensure_id();
    let event_id = frost_event
        .id
        .ok_or_else(|| KeepError::Runtime("failed to compute event ID".into()))?;
    Ok((frost_event, event_id))
}

fn assemble_signed_event(
    event_id: EventId,
    pubkey: PublicKey,
    frost_event: UnsignedEvent,
    sig_bytes: &[u8],
) -> Result<Event> {
    let sig = nostr_sdk::secp256k1::schnorr::Signature::from_slice(sig_bytes)
        .map_err(|e| CryptoError::invalid_signature(e.to_string()))?;
    Ok(Event::new(
        event_id,
        pubkey,
        frost_event.created_at,
        frost_event.kind,
        frost_event.tags,
        frost_event.content,
        sig,
    ))
}

/// The methods a client asks for. A `sign_event:<kind>` entry asks for
/// signing and nothing more: the kinds a client names are never auto-approved,
/// since a client holding the connect secret would otherwise grant itself
/// silent signing without the user ever seeing a prompt.
fn parse_permission_string(perms: &str) -> Permission {
    let mut result = Permission::empty();
    for part in perms.split(',') {
        let trimmed = part.trim();
        if trimmed.starts_with("sign_event:") {
            result |= Permission::SIGN_EVENT;
        } else {
            match trimmed {
                "get_public_key" => result |= Permission::GET_PUBLIC_KEY,
                "sign_event" => result |= Permission::SIGN_EVENT,
                "nip04_encrypt" => result |= Permission::NIP04_ENCRYPT,
                "nip04_decrypt" => result |= Permission::NIP04_DECRYPT,
                "nip44_encrypt" => result |= Permission::NIP44_ENCRYPT,
                "nip44_decrypt" => result |= Permission::NIP44_DECRYPT,
                "nip44v3_encrypt" => result |= Permission::NIP44_V3_ENCRYPT,
                "nip44v3_decrypt" => result |= Permission::NIP44_V3_DECRYPT,
                _ => {}
            }
        }
    }
    if result.is_empty() {
        Permission::DEFAULT
    } else {
        result | Permission::GET_PUBLIC_KEY
    }
}

/// What a `nostrconnect://` request asks for, and so what it is granted when
/// approved as asked. A request that names no permission asks for
/// `connect_grant`, as a `connect` that names none does.
pub fn nostrconnect_requested_grant(
    connect_grant: Permission,
    requested: Option<&str>,
) -> Permission {
    requested
        .filter(|perms| perms.split(',').any(|perm| !perm.trim().is_empty()))
        .map_or(connect_grant, parse_permission_string)
}

type SecretRenewed = Box<dyn Fn(&str) + Send + Sync>;

pub struct SignerHandler {
    keyring: Arc<Mutex<Keyring>>,
    frost_signer: Option<Arc<Mutex<FrostSigner>>>,
    network_frost_signer: Option<Arc<NetworkFrostSigner>>,
    permissions: Arc<Mutex<PermissionManager>>,
    audit: Arc<Mutex<AuditLog>>,
    callbacks: Option<Arc<dyn ServerCallbacks>>,
    rate_limiters: Mutex<HashMap<PublicKey, RateLimiter>>,
    rate_limit_config: Option<RateLimitConfig>,
    new_conn_timestamps: Mutex<VecDeque<Instant>>,
    /// The connect secret a new app must present. Unless `reusable_secret`,
    /// the first app it admits uses it up and a fresh one takes its place.
    expected_secret: Option<std::sync::Mutex<Zeroizing<String>>>,
    reusable_secret: bool,
    /// The secret was generated for this run and is given out only by it, so
    /// spending it in memory is enough.
    ephemeral_secret: bool,
    /// Told each fresh secret once it replaced a used one.
    secret_renewed: Option<SecretRenewed>,
    /// Held from a secret's spend until its renewal is announced, so
    /// announcements come in the order the secrets were spent.
    renewal_order: Mutex<()>,
    auto_approve: bool,
    /// Permissions granted to a client that connects without requesting any
    /// (many clients, e.g. nostr-tools, send no `connect` permissions). The
    /// act of approving the connection is the grant. Defaults to the
    /// least-privilege `Permission::DEFAULT`.
    connect_grant: Permission,
    /// Event kinds auto-approved per-app for every client that completes the
    /// connect handshake, granted to that specific app pubkey (revocable,
    /// auditable) rather than via the blanket `global_auto_approve` set. The
    /// mobile bunker uses this to auto-approve NIP-98 (kind 27235) for connected
    /// web clients without making it a global rule for unconnected apps.
    connect_auto_approve_kinds: HashSet<Kind>,
    relay_urls: Vec<String>,
    kill_switch: Arc<AtomicBool>,
    /// The transport (bunker URL) pubkey clients connect to. For a remote
    /// signer this differs from the signing identity returned by
    /// `get_public_key` (network-FROST: transport key vs group key), so the
    /// `connect` handshake must validate the client's target against this, not
    /// the signing pubkey.
    transport_pubkey: Option<PublicKey>,
    /// Lets one approval prompt be open at a time. Requests can reach the
    /// handler concurrently (the local server serves each connection on its
    /// own task), and the desktop and CLI prompts hold one pending request
    /// with no id on the answer, so a second prompt arriving just before a
    /// click would take the answer meant for the first.
    prompt_gate: Semaphore,
    prompt_waiters: AtomicUsize,
    /// Lets one network FROST signature be requested at a time. Relay
    /// requests from different apps are now served concurrently, and each
    /// co-sign can open an approval prompt on a co-signing device, whose
    /// prompts are built to show one request at a time. Waiters are capped
    /// and bounded like the prompt gate's, so a slow co-sign cannot pile up
    /// requests that each hold one of the server's concurrent slots.
    frost_sign_gate: Semaphore,
    frost_sign_waiters: AtomicUsize,
}

/// Requests that may wait for the open prompt to close before more are
/// refused outright, so a flood of prompting requests cannot park unbounded
/// tasks behind the gate.
const MAX_PROMPT_WAITERS: usize = 4;

/// How long a request waits for the open prompt to close: one prompt's own
/// timeout, so a waiter gets the next turn unless a later prompt took it.
/// With nobody at the screen each prompt runs its full timeout, so only the
/// first waiter is served before the rest give up as busy.
const PROMPT_GATE_WAIT: Duration = Duration::from_secs(60);

struct PromptWaiter<'a>(&'a AtomicUsize);

impl Drop for PromptWaiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

// Waits for `gate`, refusing with `busy` once MAX_PROMPT_WAITERS are already
// waiting or after PROMPT_GATE_WAIT.
async fn bounded_turn<'a>(
    gate: &'a Semaphore,
    waiters: &AtomicUsize,
    busy: impl Fn() -> KeepError,
) -> Result<tokio::sync::SemaphorePermit<'a>> {
    if waiters.fetch_add(1, Ordering::SeqCst) >= MAX_PROMPT_WAITERS {
        waiters.fetch_sub(1, Ordering::SeqCst);
        return Err(busy());
    }
    let _waiter = PromptWaiter(waiters);
    tokio::time::timeout(PROMPT_GATE_WAIT, gate.acquire())
        .await
        .map_err(|_| busy())?
        .map_err(|_| busy())
}

impl SignerHandler {
    pub fn new(
        keyring: Arc<Mutex<Keyring>>,
        permissions: Arc<Mutex<PermissionManager>>,
        audit: Arc<Mutex<AuditLog>>,
        callbacks: Option<Arc<dyn ServerCallbacks>>,
    ) -> Self {
        Self {
            keyring,
            frost_signer: None,
            network_frost_signer: None,
            permissions,
            audit,
            callbacks,
            rate_limiters: Mutex::new(HashMap::new()),
            rate_limit_config: None,
            new_conn_timestamps: Mutex::new(VecDeque::new()),
            expected_secret: None,
            reusable_secret: false,
            ephemeral_secret: false,
            secret_renewed: None,
            renewal_order: Mutex::new(()),
            auto_approve: false,
            connect_grant: Permission::DEFAULT,
            connect_auto_approve_kinds: HashSet::new(),
            relay_urls: Vec::new(),
            kill_switch: Arc::new(AtomicBool::new(false)),
            transport_pubkey: None,
            prompt_gate: Semaphore::new(1),
            frost_sign_gate: Semaphore::new(1),
            frost_sign_waiters: AtomicUsize::new(0),
            prompt_waiters: AtomicUsize::new(0),
        }
    }

    pub fn with_transport_pubkey(mut self, pubkey: PublicKey) -> Self {
        self.transport_pubkey = Some(pubkey);
        self
    }

    pub fn with_expected_secret(mut self, secret: String) -> Self {
        self.expected_secret = Some(std::sync::Mutex::new(Zeroizing::new(secret)));
        self.ephemeral_secret = false;
        self
    }

    /// [`Self::with_expected_secret`] for a secret generated for this run,
    /// which no restart serves again, so with no callbacks to persist it a
    /// connect may still spend it.
    pub fn with_ephemeral_secret(mut self, secret: String) -> Self {
        self = self.with_expected_secret(secret);
        self.ephemeral_secret = true;
        self
    }

    /// Lets the connect secret admit any number of apps. Without this only
    /// the first is admitted on it, as NIP-46 asks.
    pub fn with_reusable_secret(mut self, reusable: bool) -> Self {
        self.reusable_secret = reusable;
        self
    }

    pub fn with_secret_renewed(mut self, renewed: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.secret_renewed = Some(Box::new(renewed));
        self
    }

    /// The connect secret a new app must present now.
    pub fn connect_secret(&self) -> Option<Zeroizing<String>> {
        self.expected_secret
            .as_ref()
            .map(|slot| slot.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// Replaces the connect secret with `secret`, as when another engine on
    /// the same record spent the one this engine was built with. Does
    /// nothing on an engine built without one.
    pub fn adopt_connect_secret(&self, secret: &str) {
        if let Some(slot) = &self.expected_secret {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Zeroizing::new(secret.to_owned());
        }
    }

    fn secret_matches(current: &str, provided: Option<&str>) -> bool {
        let expected_hash = Sha256::digest(current.as_bytes());
        provided.is_some_and(|s| Sha256::digest(s.as_bytes()).ct_eq(&expected_hash).into())
    }

    /// Spends the connect secret `provided` on `client`, admitted in the
    /// table whose snapshot `grants` is, putting a fresh one in its place.
    /// A secret generated for this run is renewed in memory, since no
    /// restart serves it again, and the grant saved through
    /// `persist_paired`. A configured one is spent with the grant saved in
    /// one `commit_pairing`, so with no callbacks it is refused. Refused
    /// too when `provided` is no longer the secret, as when a publish of
    /// another engine adopted a secret it spent. Returns the fresh secret,
    /// for `announce_renewed` once the locks are let go, and whether the
    /// grant was saved.
    fn spend_secret(
        &self,
        client: &PublicKey,
        provided: Option<&str>,
        grants: Vec<keep_core::relay::StoredBunkerPermission>,
    ) -> Result<(Zeroizing<String>, bool)> {
        let invalid = || KeepError::PermissionDenied("invalid secret".into());
        let slot = self.expected_secret.as_ref().ok_or_else(invalid)?;
        let mut current = slot.lock().unwrap_or_else(|e| e.into_inner());
        if !Self::secret_matches(&current, provided) {
            return Err(invalid());
        }
        let next = Zeroizing::new(hex::encode(keep_core::crypto::try_random_bytes::<16>()?));
        let committed = match &self.callbacks {
            Some(cb) if self.ephemeral_secret => {
                if cb.persist_paired(client, grants) {
                    PairingCommit::Saved
                } else {
                    PairingCommit::GrantNotSaved
                }
            }
            None if self.ephemeral_secret => PairingCommit::Saved,
            Some(cb) => cb.commit_pairing(client, &current, &next, grants),
            None => PairingCommit::Refused,
        };
        let saved = match committed {
            PairingCommit::Refused => {
                return Err(KeepError::PermissionDenied("connect refused".into()))
            }
            PairingCommit::Saved => true,
            PairingCommit::GrantNotSaved => false,
        };
        *current = next.clone();
        Ok((next, saved))
    }

    /// Tells the renewal hook the fresh secret, then lets the next spend's
    /// announcement go. Called with only the renewal order held, so a hook
    /// may read `connect_secret`.
    fn announce_renewed(
        &self,
        renewed: Option<(Zeroizing<String>, tokio::sync::MutexGuard<'_, ()>)>,
    ) {
        if let (Some(hook), Some((secret, _turn))) = (&self.secret_renewed, renewed) {
            hook(&secret);
        }
    }

    async fn refuse_secret(&self, app_pubkey: PublicKey) -> KeepError {
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::Connect, app_pubkey)
                .with_success(false)
                .with_reason("invalid secret"),
        );
        KeepError::PermissionDenied("invalid secret".into())
    }

    pub fn with_connect_grant(mut self, grant: Permission) -> Self {
        self.connect_grant = grant;
        self
    }

    pub fn with_connect_auto_approve_kinds(mut self, kinds: HashSet<Kind>) -> Self {
        self.connect_auto_approve_kinds = kinds;
        self
    }

    pub fn with_auto_approve(mut self, auto_approve: bool) -> Self {
        self.auto_approve = auto_approve;
        self
    }

    pub fn with_frost_signer(mut self, signer: FrostSigner) -> Self {
        self.frost_signer = Some(Arc::new(Mutex::new(signer)));
        self
    }

    pub fn with_network_frost_signer(mut self, signer: NetworkFrostSigner) -> Self {
        self.network_frost_signer = Some(Arc::new(signer));
        self
    }

    pub fn with_rate_limit(mut self, config: RateLimitConfig) -> Self {
        self.rate_limit_config = Some(config);
        self
    }

    pub fn with_relay_urls(mut self, urls: Vec<String>) -> Self {
        self.relay_urls = urls;
        self
    }

    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicBool>) -> Self {
        self.kill_switch = kill_switch;
        self
    }

    pub fn set_kill_switch(&self, active: bool) {
        self.kill_switch.store(active, Ordering::Release);
    }

    /// An app revoked, a kill switch thrown, a refusal recorded for this kind
    /// or, for a request that was signing without a prompt, the kind no longer
    /// being approved, during `stage`, stops a co-signature. Each refusal is
    /// audited, since peers may already hold the signature. The permission
    /// and the decision are read under one guard, since decide() alone says
    /// Ask for a revoked app.
    async fn still_allowed_to_cosign(
        &self,
        app_pubkey: PublicKey,
        kind: Kind,
        ask: bool,
        stage: &str,
    ) -> Result<()> {
        let (permitted, decision) = {
            let pm = self.permissions.lock().await;
            (
                pm.has_permission(&app_pubkey, Permission::SIGN_EVENT),
                pm.decide(&app_pubkey, kind),
            )
        };
        let refusal = if !permitted {
            Some((
                "SIGN_EVENT revoked",
                KeepError::PermissionDenied("operation not permitted".into()),
            ))
        } else if self.kill_switch.load(Ordering::Acquire) {
            Some((
                "kill switch engaged",
                KeepError::PermissionDenied("kill switch active: all signing blocked".into()),
            ))
        } else {
            match decision {
                ApprovalDecision::Deny => Some(("kind refused", KeepError::UserRejected)),
                ApprovalDecision::Ask if !ask => Some((
                    "kind now needs approval",
                    KeepError::PermissionDenied("this kind now needs approval".into()),
                )),
                ApprovalDecision::Ask | ApprovalDecision::Allow => None,
            }
        };
        let Some((why, error)) = refusal else {
            return Ok(());
        };
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::PermissionDenied, app_pubkey)
                .with_success(false)
                .with_reason(format!("{why} during {stage}")),
        );
        Err(error)
    }

    fn check_kill_switch(&self) -> Result<()> {
        if self.kill_switch.load(Ordering::Acquire) {
            Err(KeepError::PermissionDenied(
                "kill switch active: all signing blocked".into(),
            ))
        } else {
            Ok(())
        }
    }

    const MAX_RATE_LIMITERS: usize = 1_000;
    const MAX_NEW_CONNS_PER_MINUTE: usize = 50;

    async fn check_rate_limit(&self, app_pubkey: &PublicKey) -> Result<()> {
        let config = match &self.rate_limit_config {
            Some(c) => c,
            None => return Ok(()),
        };

        let mut limiters = self.rate_limiters.lock().await;

        if !limiters.contains_key(app_pubkey) {
            let mut timestamps = self.new_conn_timestamps.lock().await;
            let cutoff = Instant::now() - std::time::Duration::from_secs(60);
            while timestamps.front().is_some_and(|&t| t < cutoff) {
                timestamps.pop_front();
            }
            if timestamps.len() >= Self::MAX_NEW_CONNS_PER_MINUTE {
                return Err(KeepError::RateLimited(60));
            }
            timestamps.push_back(Instant::now());

            if limiters.len() >= Self::MAX_RATE_LIMITERS {
                limiters.retain(|_, rl| {
                    rl.cleanup();
                    !rl.is_empty()
                });
                if limiters.len() >= Self::MAX_RATE_LIMITERS {
                    let oldest_key = limiters
                        .iter()
                        .min_by_key(|(_, rl)| rl.last_used())
                        .map(|(k, _)| *k);
                    if let Some(key) = oldest_key {
                        limiters.remove(&key);
                    }
                }
            }
        }

        let limiter = limiters
            .entry(*app_pubkey)
            .or_insert_with(|| RateLimiter::new(config.clone()));

        if limiter.check_and_record().is_allowed() {
            Ok(())
        } else {
            Err(KeepError::RateLimited(60))
        }
    }

    async fn require_permission(&self, app_pubkey: &PublicKey, perm: Permission) -> Result<()> {
        let pm = self.permissions.lock().await;
        if pm.has_permission(app_pubkey, perm) {
            Ok(())
        } else {
            drop(pm);
            self.audit.lock().await.log(
                AuditEntry::new(AuditAction::PermissionDenied, *app_pubkey)
                    .with_success(false)
                    .with_reason(format!("{perm:?} not permitted")),
            );
            Err(KeepError::PermissionDenied(
                "operation not permitted".into(),
            ))
        }
    }

    pub(crate) async fn our_pubkey(&self) -> Result<PublicKey> {
        if let Some(ref net_frost) = self.network_frost_signer {
            Ok(PublicKey::from_slice(net_frost.group_pubkey())
                .map_err(|e| CryptoError::invalid_key(format!("pubkey: {e}")))?)
        } else if let Some(ref frost) = self.frost_signer {
            let signer = frost.lock().await;
            Ok(PublicKey::from_slice(signer.group_pubkey())
                .map_err(|e| CryptoError::invalid_key(format!("pubkey: {e}")))?)
        } else {
            let keyring = self.keyring.lock().await;
            let slot = keyring
                .get_primary()
                .ok_or_else(|| KeepError::KeyNotFound("no signing key".into()))?;
            Ok(PublicKey::from_slice(&slot.pubkey)
                .map_err(|e| CryptoError::invalid_key(format!("pubkey: {e}")))?)
        }
    }

    pub(crate) async fn live_apps(&self) -> HashSet<PublicKey> {
        self.permissions.lock().await.live_apps()
    }

    /// Why a connect from `app_pubkey` would not be admitted now, if it would
    /// not, without changing anything.
    async fn admission_refused(&self, app_pubkey: &PublicKey) -> Option<&'static str> {
        let listing = self
            .callbacks
            .as_ref()
            .map_or(ClientListing::Unrestricted, |cb| cb.client_listing());
        let pm = self.permissions.lock().await;
        let admitted = match &listing {
            ClientListing::Unrestricted => pm.would_connect(app_pubkey),
            ClientListing::Listed(listed) => pm.would_admit_listed(app_pubkey, listed),
            ClientListing::Unavailable => return Some("app list unreadable"),
        };
        (!admitted).then_some("too many connected apps")
    }

    pub async fn handle_connect(
        &self,
        app_pubkey: PublicKey,
        our_pubkey: Option<PublicKey>,
        secret: Option<String>,
        permissions: Option<String>,
    ) -> Result<ConnectAuthorization> {
        self.check_rate_limit(&app_pubkey).await?;

        let app_id = &app_pubkey.to_hex()[..8];
        let name = format!("App {app_id}");

        // Whether the secret matched. Settled again under the permissions
        // lock below.
        let mut secret_check = None;
        let authorization = if let Some(current) = self.connect_secret() {
            let valid = Self::secret_matches(&current, secret.as_deref());
            drop(current);
            // An app still holding a live grant reconnects without the secret
            // it used up. Any other app must present the current one.
            if !valid
                && (self.reusable_secret || !self.permissions.lock().await.is_live(&app_pubkey))
            {
                return Err(self.refuse_secret(app_pubkey).await);
            }
            secret_check = Some(valid);
            ConnectAuthorization::SecretMatched
        } else if !self.auto_approve {
            // Nobody is asked to approve a connect admission would refuse.
            // Admission itself runs after approval, on the list read again.
            // The client is told only that it was rejected, as when the owner
            // says no, so an unapproved key learns nothing of the signer's
            // state.
            if let Some(why) = self.admission_refused(&app_pubkey).await {
                self.audit.lock().await.log(
                    AuditEntry::new(AuditAction::Connect, app_pubkey)
                        .with_success(false)
                        .with_reason(format!("not admitted before asking: {why}")),
                );
                return Err(KeepError::UserRejected);
            }
            // Connect-time approval ignores the remember-duration today: the
            // app-level lifetime is configured separately via the bunker's
            // existing connect path. Per-kind remember semantics apply at
            // `sign_event` (where #575 surfaced the silent NIP-98 grant).
            let result = self
                .request_approval(ApprovalRequest {
                    app_pubkey,
                    app_name: name.clone(),
                    method: "connect".into(),
                    event_kind: None,
                    event_content: None,
                    requested_permissions: permissions.clone(),
                    http_auth: None,
                })
                .await
                // A busy refusal, or the kill switch found after waiting,
                // would tell an unapproved key that another prompt is open.
                // It is told it was rejected, as when the owner says no, and
                // nothing is recorded as that answer.
                .map_err(|e| match e {
                    KeepError::CapacityExceeded(_) | KeepError::PermissionDenied(_) => {
                        KeepError::UserRejected
                    }
                    other => other,
                })?;
            if !result.approved {
                self.audit.lock().await.log(
                    AuditEntry::new(AuditAction::UserRejected, app_pubkey)
                        .with_success(false)
                        .with_reason("connect"),
                );
                return Err(KeepError::UserRejected);
            }
            ConnectAuthorization::UserApproved
        } else {
            ConnectAuthorization::AutoApproved
        };

        if let Some(expected) = our_pubkey {
            // The client targets the transport (bunker URL) pubkey, which for a
            // remote signer differs from the signing identity. Validate against
            // the transport pubkey when known, falling back to the signing key
            // (single-key mode, where they are the same).
            let actual = match self.transport_pubkey {
                Some(pk) => pk,
                None => self.our_pubkey().await?,
            };
            if expected != actual {
                return Err(CryptoError::invalid_key("pubkey mismatch").into());
            }
        }

        let mut requested_perms = permissions
            .as_deref()
            .map_or(self.connect_grant, parse_permission_string);
        if secret_check.is_some() {
            // Nobody saw this connect, so the client gets at most what the
            // operator lets a connect grant; what it asks for can only narrow
            // that.
            requested_perms &= self.connect_grant | Permission::GET_PUBLIC_KEY;
        }
        let auto_kinds = self.connect_auto_approve_kinds.clone();

        let listing = self
            .callbacks
            .as_ref()
            .map_or(ClientListing::Unrestricted, |cb| cb.client_listing());
        // Taken before the permissions lock, so a connect waiting behind a
        // slow renewal announcement holds nothing another request needs.
        let mut turn = if secret_check == Some(true) && !self.reusable_secret {
            Some(self.renewal_order.lock().await)
        } else {
            None
        };
        let mut pm = self.permissions.lock().await;
        let mut authorization = authorization;
        let mut consumed = false;
        if let Some(valid) = secret_check {
            // Read again under the lock, so a revoke that lands after the
            // check above leaves this connect needing the secret. Only a live
            // grant readmits, keeping the permissions it holds. An app with
            // no grant, or an expired one, presents the current secret.
            let readmitted = !self.reusable_secret && pm.is_live(&app_pubkey);
            if !valid && !readmitted {
                drop(pm);
                return Err(self.refuse_secret(app_pubkey).await);
            }
            if readmitted {
                authorization = ConnectAuthorization::Readmitted;
            }
            // Spent under the permissions lock, so of two connects racing
            // with the same secret only the first is admitted on it. Whether
            // admission takes the app is settled first without changing the
            // table, so a secret that cannot be spent evicts nobody.
            let fits = match &listing {
                ClientListing::Unrestricted => pm.would_connect(&app_pubkey),
                ClientListing::Listed(listed) => pm.would_admit_listed(&app_pubkey, listed),
                ClientListing::Unavailable => false,
            };
            if valid && !readmitted && !self.reusable_secret {
                if !fits {
                    drop(pm);
                    drop(turn);
                    self.audit.lock().await.log(
                        AuditEntry::new(AuditAction::Connect, app_pubkey)
                            .with_success(false)
                            .with_reason("not admitted"),
                    );
                    return Err(match listing {
                        ClientListing::Unavailable => KeepError::PermissionDenied(
                            "the connected app list cannot be read".into(),
                        ),
                        _ => KeepError::CapacityExceeded("too many connected apps".into()),
                    });
                }
                consumed = true;
            }
        }
        if !consumed {
            drop(turn.take());
        }
        if self.auto_approve && authorization != ConnectAuthorization::Readmitted {
            requested_perms = Permission::ALL;
        }
        // Put back if the secret cannot be spent, so a refused pairing
        // evicts and admits nobody.
        let before = consumed.then(|| pm.clone());
        let (refusal, dropped) = match &listing {
            ClientListing::Unrestricted => (None, false),
            ClientListing::Listed(listed) => {
                let (admitted, dropped) = pm.admit_listed(&app_pubkey, listed);
                let refusal = (!admitted)
                    .then(|| KeepError::CapacityExceeded("too many connected apps".into()));
                (refusal, dropped)
            }
            ClientListing::Unavailable => (
                Some(KeepError::PermissionDenied(
                    "the connected app list cannot be read".into(),
                )),
                false,
            ),
        };
        if let Some(e) = refusal {
            if let Some(before) = before {
                *pm = before;
            }
            let dropped = dropped && !consumed;
            drop(pm);
            drop(turn);
            if dropped {
                self.persist_permissions().await;
            }
            self.audit.lock().await.log(
                AuditEntry::new(AuditAction::Connect, app_pubkey)
                    .with_success(false)
                    .with_reason("not admitted"),
            );
            return Err(e);
        }
        if consumed {
            // An expired grant left in the table would be kept as it is, so
            // the app that used the secret gets a fresh one instead.
            pm.revoke(&app_pubkey);
        }
        if !pm.connect_with_permissions(app_pubkey, name.clone(), requested_perms, auto_kinds) {
            if let Some(before) = before {
                *pm = before;
            }
            drop(pm);
            drop(turn);
            self.audit.lock().await.log(
                AuditEntry::new(AuditAction::Connect, app_pubkey)
                    .with_success(false)
                    .with_reason("not admitted"),
            );
            return Err(KeepError::CapacityExceeded(
                "too many connected apps".into(),
            ));
        }
        let mut renewed = None;
        let mut saved = !dropped;
        if consumed {
            // Paired, so the grant this secret admitted is persisted and
            // restored with its own permissions, and the app reconnects on
            // it after a restart without the secret it used up.
            pm.pair(&app_pubkey);
            match self.spend_secret(&app_pubkey, secret.as_deref(), pm.stored_snapshot()) {
                Ok((fresh, grant_saved)) => {
                    renewed = turn.take().map(|turn| (fresh, turn));
                    saved = grant_saved;
                }
                Err(e) => {
                    // Nothing was spent, so nothing is left admitted on it.
                    if let Some(before) = before {
                        *pm = before;
                    }
                    drop(pm);
                    drop(turn);
                    self.audit.lock().await.log(
                        AuditEntry::new(AuditAction::Connect, app_pubkey)
                            .with_success(false)
                            .with_reason(e.to_string()),
                    );
                    return Err(e);
                }
            }
        }
        drop(pm);
        self.announce_renewed(renewed);
        if !consumed && !saved {
            saved = self.persist_permissions().await;
        }
        // The secret is spent, so a grant the embedder spent it without
        // saving does not fail the connect. It is reported instead, since a
        // restart will not restore it.
        if consumed && !saved {
            self.report_grant_not_saved(app_pubkey).await;
        }

        let mut audit = self.audit.lock().await;
        if consumed {
            audit.log(
                AuditEntry::new(AuditAction::Connect, app_pubkey)
                    .with_app_name(&name)
                    .with_reason("connect secret used up and replaced"),
            );
        }
        audit.log(AuditEntry::new(AuditAction::Connect, app_pubkey).with_app_name(&name));
        drop(audit);

        info!(app_id, "app connected");
        Ok(authorization)
    }

    pub async fn handle_get_public_key(&self, app_pubkey: PublicKey) -> Result<PublicKey> {
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::GET_PUBLIC_KEY)
            .await?;

        let pubkey = self.our_pubkey().await?;

        self.audit
            .lock()
            .await
            .log(AuditEntry::new(AuditAction::GetPublicKey, app_pubkey));

        Ok(pubkey)
    }

    pub async fn handle_sign_event(
        &self,
        app_pubkey: PublicKey,
        unsigned_event: UnsignedEvent,
    ) -> Result<Event> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;

        let kind = unsigned_event.kind;

        self.require_permission(&app_pubkey, Permission::SIGN_EVENT)
            .await?;
        reject_ambiguous_nip98(&unsigned_event)?;

        // A refusal the user already gave is consulted before prompting. Without
        // this, saying no decides one request and nothing more: a client that
        // retries turns a single refusal into a prompt every retry interval,
        // and the only way to stop it is revoking the app entirely, which is a
        // far broader answer than the one the user gave.
        let decision = self.permissions.lock().await.decide(&app_pubkey, kind);
        // Matched exhaustively rather than compared. A fourth variant added
        // later would match neither `== Deny` nor `== Ask` and fall through
        // both blocks into signing, which is a fail-open at a signing boundary
        // and precisely what this enum exists to prevent. A match makes that a
        // compile error instead of a silent authorisation.
        let ask = match decision {
            ApprovalDecision::Deny => {
                // Deliberately not audited. The user's refusal was recorded when
                // they gave it; this is that answer being replayed, not a new
                // decision. Auditing here would write one entry per retry at
                // line rate into the same ring that carries signing history,
                // which is the amplification a sibling crate had to undo one
                // change earlier: an unbounded stream evicting the record it
                // was added to strengthen.
                return Err(KeepError::UserRejected);
            }
            ApprovalDecision::Ask => true,
            ApprovalDecision::Allow => false,
        };

        if ask {
            let result = self
                .request_approval(ApprovalRequest {
                    app_pubkey,
                    app_name: self.get_app_name(&app_pubkey).await,
                    method: "sign_event".into(),
                    event_kind: Some(kind),
                    // Sanitize the content preview like the NIP-98 fields: it is
                    // attacker-controlled and lands in the same approval popup,
                    // where an unstripped newline/bidi sequence could inject fake
                    // lines or reorder text above the approve prompt.
                    event_content: Some(sanitize_prompt_field(
                        &unsigned_event.content,
                        CONTENT_PREVIEW_MAX,
                    )),
                    requested_permissions: None,
                    http_auth: nip98_http_auth(&unsigned_event),
                })
                .await?;

            if !result.approved {
                // The result already carried a duration; nothing read it on this
                // branch, so "no, and stop asking for an hour" was
                // indistinguishable from "no, this once". Recording it is what
                // makes a refusal hold against a client that retries.
                //
                // Only bounded windows are remembered. `Forever` yields no
                // duration here, and that is the right outcome rather than a
                // gap: these refusals are in-memory, so a forever refusal would
                // quietly disappear on the next restart, and promising forever
                // while delivering until-restart is worse than not offering it.
                // Revoking the app is the instrument for a permanent no.
                //
                // NIP-98 is clamped exactly as an approval is, so a refusal can
                // never be remembered longer than an approval could.
                let remember = if kind == NIP98_HTTP_AUTH {
                    clamp_nip98_remember(result.remember)
                } else {
                    result.remember
                };
                if let Some(secs) = remember.as_seconds() {
                    self.permissions
                        .lock()
                        .await
                        .deny_kind_for(&app_pubkey, kind, secs);
                }
                self.audit.lock().await.log(
                    AuditEntry::new(AuditAction::UserRejected, app_pubkey)
                        .with_event_kind(kind)
                        .with_success(false),
                );
                return Err(KeepError::UserRejected);
            }

            // The prompt can stay open for a minute, in which the app may be
            // revoked or the kill switch thrown. Either way the approval signs
            // nothing and grants nothing.
            self.require_permission(&app_pubkey, Permission::SIGN_EVENT)
                .await?;
            self.check_kill_switch()?;

            // #575: when the user approves with a remember-duration, persist
            // a per-app, per-kind grant so subsequent requests within the
            // window skip the prompt. `JustThisTime` is the one-shot default
            // and does not persist; the next request prompts again.
            //
            // #613: NIP-98 (kind 27235) carries security-relevant url/method
            // in tags the prompt does not surface, so a long-lived grant would
            // auto-approve any url/method after one tap (bearer-credential
            // threat). The remember is opt-in and clamped to a short window
            // (`NIP98_MAX_REMEMBER_SECS`); `Forever` is never honored.
            let remember = if kind == NIP98_HTTP_AUTH {
                clamp_nip98_remember(result.remember)
            } else {
                result.remember
            };
            match remember {
                RememberDuration::JustThisTime => {}
                RememberDuration::Forever => {
                    let granted = self
                        .permissions
                        .lock()
                        .await
                        .grant_kind_forever(&app_pubkey, kind);
                    if granted {
                        self.audit.lock().await.log(
                            AuditEntry::new(AuditAction::PermissionChanged, app_pubkey)
                                .with_event_kind(kind)
                                .with_reason("grant kind forever"),
                        );
                        self.persist_permissions().await;
                    }
                }
                timed => {
                    if let Some(secs) = timed.as_seconds() {
                        let granted =
                            self.permissions
                                .lock()
                                .await
                                .grant_kind_for(&app_pubkey, kind, secs);
                        if granted {
                            self.audit.lock().await.log(
                                AuditEntry::new(AuditAction::PermissionChanged, app_pubkey)
                                    .with_event_kind(kind)
                                    .with_reason(format!("grant kind for {secs}s")),
                            );
                            self.persist_permissions().await;
                        }
                    }
                }
            }
        }

        self.check_kill_switch()?;

        let signed_event = if let Some(ref net_frost) = self.network_frost_signer {
            let pubkey = PublicKey::from_slice(net_frost.group_pubkey())
                .map_err(|e| CryptoError::invalid_key(format!("pubkey: {e}")))?;
            let (frost_event, event_id) = event_for_signer(pubkey, &unsigned_event)?;
            // #529: pass the full unsigned event as a structured payload so
            // co-signers can recompute the id and reject a cross-domain
            // label spoof (e.g. a Bitcoin sighash relabeled as nostr-event).
            let _one_cosign = bounded_turn(&self.frost_sign_gate, &self.frost_sign_waiters, || {
                KeepError::CapacityExceeded("another FROST signature is underway".into())
            })
            .await?;
            // The wait for the turn and the round itself can each be long.
            self.still_allowed_to_cosign(app_pubkey, kind, ask, "waiting to co-sign")
                .await?;
            let sig_bytes = net_frost
                .sign_nostr_event(event_id.as_bytes(), &frost_event)
                .await?;
            self.still_allowed_to_cosign(app_pubkey, kind, ask, "the co-sign round")
                .await?;
            assemble_signed_event(event_id, pubkey, frost_event, &sig_bytes)?
        } else if let Some(ref frost) = self.frost_signer {
            let signer = frost.lock().await;
            let pubkey = PublicKey::from_slice(signer.group_pubkey())
                .map_err(|e| CryptoError::invalid_key(format!("pubkey: {e}")))?;
            let (frost_event, event_id) = event_for_signer(pubkey, &unsigned_event)?;
            let sig_bytes = signer.sign(event_id.as_bytes())?;
            assemble_signed_event(event_id, pubkey, frost_event, &sig_bytes)?
        } else {
            let keyring = self.keyring.lock().await;
            let slot = keyring
                .get_primary()
                .ok_or_else(|| KeepError::KeyNotFound("no signing key".into()))?;

            let keypair = slot.to_nostr_keypair()?;
            let secret = SecretKey::from_slice(keypair.secret_bytes())
                .map_err(|e| CryptoError::invalid_key(format!("secret key: {e}")))?;
            let keys = Keys::new(secret);

            let (event, _) = event_for_signer(keys.public_key(), &unsigned_event)?;
            event
                .sign(&keys)
                .await
                .map_err(|e| CryptoError::invalid_signature(format!("signing: {e}")))?
        };

        let mut keyring = self.keyring.lock().await;
        if let Some(slot) = keyring.get_primary_mut() {
            slot.session_sign_count += 1;
        }
        drop(keyring);

        self.permissions.lock().await.record_usage(&app_pubkey);

        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::SignEvent, app_pubkey)
                .with_event_kind(kind)
                .with_event_id(signed_event.id),
        );

        let event_kind = kind.as_u16();
        let event_id = &signed_event.id.to_hex()[..8];
        debug!(event_kind, event_id, "signed event");
        Ok(signed_event)
    }

    async fn primary_secret_key(&self) -> Result<SecretKey> {
        let keyring = self.keyring.lock().await;
        let slot = keyring
            .get_primary()
            .ok_or_else(|| KeepError::KeyNotFound("no signing key".into()))?;
        let keypair = slot.to_nostr_keypair()?;
        Ok(SecretKey::from_slice(keypair.secret_bytes())
            .map_err(|e| CryptoError::invalid_key(format!("secret key: {e}")))?)
    }

    // Asks the user to approve `method`, then checks again that the app still
    // holds `perm`: it may have been revoked while the prompt was open.
    async fn require_approval(
        &self,
        app_pubkey: PublicKey,
        method: &str,
        perm: Permission,
    ) -> Result<()> {
        let request = ApprovalRequest {
            app_pubkey,
            app_name: self.get_app_name(&app_pubkey).await,
            method: method.into(),
            event_kind: None,
            event_content: None,
            requested_permissions: None,
            http_auth: None,
        };
        if self.request_approval(request).await?.approved {
            self.require_permission(&app_pubkey, perm).await
        } else {
            self.audit.lock().await.log(
                AuditEntry::new(AuditAction::UserRejected, app_pubkey)
                    .with_success(false)
                    .with_reason(method),
            );
            Err(KeepError::UserRejected)
        }
    }

    pub async fn handle_nip44_encrypt(
        &self,
        app_pubkey: PublicKey,
        recipient: PublicKey,
        plaintext: &str,
    ) -> Result<String> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::NIP44_ENCRYPT)
            .await?;
        self.require_approval(app_pubkey, "nip44_encrypt", Permission::NIP44_ENCRYPT)
            .await?;
        self.check_kill_switch()?;
        let secret = self.primary_secret_key().await?;
        let ciphertext = nip44::encrypt(&secret, &recipient, plaintext, nip44::Version::V2)
            .map_err(|e| CryptoError::encryption(format!("NIP-44: {e}")))?;

        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::Nip44Encrypt, app_pubkey).with_peer_pubkey(recipient),
        );

        Ok(ciphertext)
    }

    pub async fn handle_nip44_decrypt(
        &self,
        app_pubkey: PublicKey,
        sender: PublicKey,
        ciphertext: &str,
    ) -> Result<String> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::NIP44_DECRYPT)
            .await?;
        self.require_approval(app_pubkey, "nip44_decrypt", Permission::NIP44_DECRYPT)
            .await?;
        self.check_kill_switch()?;

        let secret = self.primary_secret_key().await?;
        let plaintext = nip44::decrypt(&secret, &sender, ciphertext)
            .map_err(|e| CryptoError::decryption(format!("NIP-44: {e}")))?;

        self.audit
            .lock()
            .await
            .log(AuditEntry::new(AuditAction::Nip44Decrypt, app_pubkey).with_peer_pubkey(sender));

        Ok(plaintext)
    }

    pub async fn handle_nip44_v3_encrypt(
        &self,
        app_pubkey: PublicKey,
        recipient: PublicKey,
        kind: u32,
        scope: &str,
        plaintext: &str,
    ) -> Result<String> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::NIP44_V3_ENCRYPT)
            .await?;
        self.require_approval(app_pubkey, "nip44v3_encrypt", Permission::NIP44_V3_ENCRYPT)
            .await?;
        self.check_kill_switch()?;
        let secret = self.primary_secret_key().await?;
        let ss = keep_core::crypto::nip44::shared_secret(
            &Zeroizing::new(secret.to_secret_bytes()),
            &recipient.to_bytes(),
        )
        .map_err(|e| CryptoError::encryption(format!("NIP-44 v3 ECDH: {e}")))?;
        let payload = keep_core::crypto::nip44::encrypt_v3(&ss, plaintext.as_bytes(), kind, scope)
            .map_err(|e| CryptoError::encryption(format!("NIP-44 v3: {e}")))?;
        let b64 = ::base64::engine::general_purpose::STANDARD.encode(&payload);
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::Nip44V3Encrypt, app_pubkey).with_peer_pubkey(recipient),
        );
        Ok(b64)
    }

    pub async fn handle_nip44_v3_decrypt(
        &self,
        app_pubkey: PublicKey,
        sender: PublicKey,
        kind: u32,
        scope: &str,
        ciphertext_b64: &str,
    ) -> Result<String> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::NIP44_V3_DECRYPT)
            .await?;
        self.require_approval(app_pubkey, "nip44v3_decrypt", Permission::NIP44_V3_DECRYPT)
            .await?;
        self.check_kill_switch()?;
        let secret = self.primary_secret_key().await?;
        let ss = keep_core::crypto::nip44::shared_secret(
            &Zeroizing::new(secret.to_secret_bytes()),
            &sender.to_bytes(),
        )
        .map_err(|e| CryptoError::decryption(format!("NIP-44 v3 ECDH: {e}")))?;
        let payload = ::base64::engine::general_purpose::STANDARD
            .decode(ciphertext_b64)
            .map_err(|_| CryptoError::decryption("NIP-44 v3: invalid base64".to_string()))?;
        let plaintext = keep_core::crypto::nip44::decrypt_v3(&ss, &payload, kind, scope)
            .map_err(|e| CryptoError::decryption(format!("NIP-44 v3: {e}")))?;
        let out = String::from_utf8(plaintext)
            .map_err(|_| CryptoError::decryption("NIP-44 v3: invalid utf8".to_string()))?;
        self.audit
            .lock()
            .await
            .log(AuditEntry::new(AuditAction::Nip44V3Decrypt, app_pubkey).with_peer_pubkey(sender));
        Ok(out)
    }

    pub async fn handle_nip04_encrypt(
        &self,
        app_pubkey: PublicKey,
        recipient: PublicKey,
        plaintext: &str,
    ) -> Result<String> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::NIP04_ENCRYPT)
            .await?;
        self.require_approval(app_pubkey, "nip04_encrypt", Permission::NIP04_ENCRYPT)
            .await?;
        self.check_kill_switch()?;
        let secret = self.primary_secret_key().await?;
        let ciphertext = nip04::encrypt(&secret, &recipient, plaintext)
            .map_err(|e| CryptoError::encryption(format!("NIP-04: {e}")))?;

        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::Nip04Encrypt, app_pubkey).with_peer_pubkey(recipient),
        );

        Ok(ciphertext)
    }

    pub async fn handle_nip04_decrypt(
        &self,
        app_pubkey: PublicKey,
        sender: PublicKey,
        ciphertext: &str,
    ) -> Result<String> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::NIP04_DECRYPT)
            .await?;
        self.require_approval(app_pubkey, "nip04_decrypt", Permission::NIP04_DECRYPT)
            .await?;
        self.check_kill_switch()?;

        let secret = self.primary_secret_key().await?;
        let plaintext = nip04::decrypt(&secret, &sender, ciphertext)
            .map_err(|e| CryptoError::decryption(format!("NIP-04: {e}")))?;

        self.audit
            .lock()
            .await
            .log(AuditEntry::new(AuditAction::Nip04Decrypt, app_pubkey).with_peer_pubkey(sender));

        Ok(plaintext)
    }

    pub async fn handle_switch_relays(&self, app_pubkey: PublicKey) -> Result<Option<Vec<String>>> {
        self.check_kill_switch()?;
        self.check_rate_limit(&app_pubkey).await?;
        self.require_permission(&app_pubkey, Permission::GET_PUBLIC_KEY)
            .await?;

        self.audit
            .lock()
            .await
            .log(AuditEntry::new(AuditAction::SwitchRelays, app_pubkey));

        let relays = (!self.relay_urls.is_empty()).then(|| self.relay_urls.clone());
        Ok(relays)
    }

    pub async fn register_client(
        &self,
        app_pubkey: PublicKey,
        name: String,
        permissions_str: Option<&str>,
    ) -> Result<()> {
        let perms = permissions_str.map_or(self.connect_grant, parse_permission_string);
        self.register_with(app_pubkey, name, perms).await
    }

    /// Registers a `nostrconnect://` client with what the user approved,
    /// never more than the request asked for. A request that names no
    /// permission asks for the connect grant, as a `connect` that names none
    /// does, and an approval of `None` is the request as asked.
    pub async fn register_nostrconnect_client(
        &self,
        app_pubkey: PublicKey,
        name: String,
        requested: Option<&str>,
        approved: Option<&str>,
    ) -> Result<()> {
        let requested = nostrconnect_requested_grant(self.connect_grant, requested);
        let perms = approved.map_or(requested, |a| parse_permission_string(a) & requested);
        self.register_with(app_pubkey, name, perms).await
    }

    async fn register_with(
        &self,
        app_pubkey: PublicKey,
        name: String,
        requested_perms: Permission,
    ) -> Result<()> {
        self.check_rate_limit(&app_pubkey).await?;

        let auto_kinds = self.connect_auto_approve_kinds.clone();

        let mut pm = self.permissions.lock().await;
        if !pm.connect_with_permissions(app_pubkey, name.clone(), requested_perms, auto_kinds) {
            return Err(KeepError::CapacityExceeded(
                "too many connected apps".into(),
            ));
        }
        drop(pm);

        self.audit
            .lock()
            .await
            .log(AuditEntry::new(AuditAction::Connect, app_pubkey).with_app_name(&name));

        info!(app_id = &app_pubkey.to_hex()[..8], "client registered");
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn restore_client(
        &self,
        pubkey: PublicKey,
        name: String,
        permissions: Permission,
        auto_kinds: HashSet<Kind>,
        duration: PermissionDuration,
        connected_at: Timestamp,
        timed_kind_grants: HashMap<Kind, u64>,
        explicitly_remembered: Option<bool>,
    ) {
        let mut pm = self.permissions.lock().await;
        pm.restore_persisted(
            pubkey,
            name,
            permissions,
            auto_kinds,
            duration,
            connected_at,
            timed_kind_grants,
            explicitly_remembered,
            false,
        );
    }

    /// Replaces every client's grants with `apps`, restored as a start
    /// restores its persisted grants. For an engine that has not served yet,
    /// whose table holds only what its start restored.
    pub async fn replace_restored_grants(&self, apps: &[crate::server::PreGrantedApp]) {
        let mut pm = self.permissions.lock().await;
        pm.revoke_all();
        crate::server::restore_pre_grants(&mut pm, apps);
    }

    /// Marks a registered `nostrconnect://` client paired, so its grant is
    /// persisted and restored as a remembered client's is, and persists the
    /// grants. Returns whether the client is registered.
    pub async fn pair_client(&self, pubkey: &PublicKey) -> bool {
        let paired = self.permissions.lock().await.pair(pubkey);
        if paired {
            self.persist_permissions().await;
        }
        paired
    }

    pub async fn update_client_permissions(&self, pubkey: &PublicKey, permissions: Permission) {
        let mut pm = self.permissions.lock().await;
        pm.set_permissions(pubkey, permissions);
        drop(pm);
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::PermissionChanged, *pubkey)
                .with_reason(format!("permissions={permissions:?}")),
        );
        self.persist_permissions().await;
    }

    pub async fn update_client_duration(&self, pubkey: &PublicKey, duration: PermissionDuration) {
        let mut pm = self.permissions.lock().await;
        pm.set_duration(pubkey, duration);
        drop(pm);
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::PermissionChanged, *pubkey)
                .with_reason(format!("duration={duration:?}")),
        );
        self.persist_permissions().await;
    }

    pub async fn update_client_auto_kinds(&self, pubkey: &PublicKey, kinds: HashSet<Kind>) {
        let mut pm = self.permissions.lock().await;
        pm.set_auto_approve_kinds_for_app(pubkey, kinds);
        drop(pm);
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::PermissionChanged, *pubkey)
                .with_reason("auto_approve_kinds updated"),
        );
        self.persist_permissions().await;
    }

    pub async fn list_clients(&self) -> Vec<AppPermission> {
        let pm = self.permissions.lock().await;
        pm.list_apps().cloned().collect()
    }

    pub async fn revoke_client(&self, pubkey: &PublicKey) {
        self.permissions.lock().await.revoke(pubkey);
        self.persist_permissions().await;
    }

    pub async fn revoke_all_clients(&self) {
        self.permissions.lock().await.revoke_all();
        self.persist_permissions().await;
    }

    /// Snapshot the current grants and hand them to the consumer's persistence
    /// callback. No-op when no callbacks are configured (e.g. headless CLI use).
    /// Called after every grant write or revoke so the durable store always
    /// mirrors the in-memory engine state, keeping the engine the single source
    /// of truth for NIP-46 remember-grants.
    async fn persist_permissions(&self) -> bool {
        let Some(ref callbacks) = self.callbacks else {
            return true;
        };
        // Hold the permissions lock across both the snapshot and the durable
        // write so concurrent grant/revoke persists commit in the same order
        // they were snapshotted. Dropping the lock before the callback lets two
        // persists race (snapshot in one order, write in the reverse) and
        // durably resurrect a revoked client on the next restart.
        let pm = self.permissions.lock().await;
        let snapshot = pm.stored_snapshot();
        callbacks.persist_permissions(snapshot)
    }

    async fn report_grant_not_saved(&self, app_pubkey: PublicKey) {
        const REASON: &str = "the grant could not be saved, so a restart will not restore it";
        self.audit.lock().await.log(
            AuditEntry::new(AuditAction::Connect, app_pubkey)
                .with_success(false)
                .with_reason(REASON),
        );
        if let Some(cb) = &self.callbacks {
            cb.on_log(LogEvent {
                app: app_pubkey.to_hex()[..8].to_string(),
                action: GRANT_NOT_SAVED.into(),
                success: false,
                detail: Some(REASON.into()),
            });
        }
    }

    pub async fn revoke_session_apps(&self) {
        let mut pm = self.permissions.lock().await;
        pm.revoke_session_apps();
    }

    pub(crate) async fn get_app_name(&self, pubkey: &PublicKey) -> String {
        let pm = self.permissions.lock().await;
        pm.get_app(pubkey)
            .map(|app| app.name.clone())
            .unwrap_or_else(|| pubkey.to_hex()[..8].to_string())
    }

    async fn request_approval(&self, mut request: ApprovalRequest) -> Result<ApprovalResult> {
        // Sanitize the client-declared app name and method at this single choke point, which every
        // approval path funnels through before any surface callback. Without this, an app name or
        // method carrying bidi overrides (U+202E) or control characters would render raw in the
        // approval prompt an operator approves from (keep-cli TUI, keep-web, mobile, desktop) and
        // could spoof or corrupt it. The content preview and NIP-98 url/method are already sanitized
        // where they are built; this closes the same gap for app_name and method on every surface.
        request.app_name = sanitize_prompt_field(&request.app_name, APP_NAME_DISPLAY_MAX);
        request.method = sanitize_prompt_field(&request.method, METHOD_DISPLAY_MAX);
        if let Some(ref callbacks) = self.callbacks {
            // Refused as busy rather than as rejected: nobody said no, so
            // nothing may be remembered or audited as the user's answer.
            let busy = || KeepError::CapacityExceeded("another approval prompt is open".into());
            let _permit = bounded_turn(&self.prompt_gate, &self.prompt_waiters, busy).await?;
            // The wait can be most of a minute, in which the kill switch may
            // have been thrown. Nobody should be asked about a request that
            // would be refused anyway.
            self.check_kill_switch()?;
            return Ok(callbacks.request_approval(request));
        }
        if self.auto_approve {
            warn!(method = %request.method, "auto-approving in headless mode");
            return Ok(ApprovalResult::approved_once());
        }
        warn!(method = %request.method, "denying request: no approval callbacks configured");
        Ok(ApprovalResult::rejected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::permissions::PermissionManager;
    use crate::NIP98_HTTP_AUTH;
    use keep_core::keyring::Keyring;
    use keep_core::keys::{KeyType, NostrKeypair};

    fn setup_keyring() -> Arc<Mutex<Keyring>> {
        let mut keyring = Keyring::new();
        let keypair = NostrKeypair::generate().unwrap();
        keyring
            .load_key(
                *keypair.public_bytes(),
                *keypair.secret_bytes(),
                KeyType::Nostr,
                "test".to_string(),
            )
            .unwrap();
        Arc::new(Mutex::new(keyring))
    }

    fn setup_handler() -> SignerHandler {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        SignerHandler::new(keyring, permissions, audit, None).with_auto_approve(true)
    }

    /// Records every `request_approval` invocation (by method) so a test can
    /// assert which operations triggered an interactive prompt. Approves all.
    struct RecordingCallbacks {
        methods: std::sync::Mutex<Vec<String>>,
        app_names: std::sync::Mutex<Vec<String>>,
        http_auth: std::sync::Mutex<Option<HttpAuthDetails>>,
    }
    impl RecordingCallbacks {
        fn new() -> Self {
            Self {
                methods: std::sync::Mutex::new(Vec::new()),
                app_names: std::sync::Mutex::new(Vec::new()),
                http_auth: std::sync::Mutex::new(None),
            }
        }
    }
    impl crate::types::ServerCallbacks for RecordingCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, request: ApprovalRequest) -> ApprovalResult {
            self.app_names.lock().unwrap().push(request.app_name);
            self.methods.lock().unwrap().push(request.method);
            if request.http_auth.is_some() {
                *self.http_auth.lock().unwrap() = request.http_auth;
            }
            ApprovalResult::approved_once()
        }
        fn on_connect(&self, _pubkey: &str, _name: &str, _authorization: ConnectAuthorization) {}
    }

    /// Approves every prompt to remember forever, but first leaves the asking
    /// app with only `GET_PUBLIC_KEY`, as a user taking a permission away
    /// while its prompt was open would.
    struct RevokesThenApproves(Arc<Mutex<PermissionManager>>);
    impl crate::types::ServerCallbacks for RevokesThenApproves {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, request: ApprovalRequest) -> ApprovalResult {
            let permissions = Arc::clone(&self.0);
            std::thread::spawn(move || {
                permissions
                    .blocking_lock()
                    .set_permissions(&request.app_pubkey, Permission::GET_PUBLIC_KEY)
            })
            .join()
            .unwrap();
            ApprovalResult {
                approved: true,
                remember: RememberDuration::Forever,
            }
        }
    }

    // An approval that comes back for an app revoked while its prompt was
    // open signs nothing, decrypts nothing and grants nothing.
    #[tokio::test]
    async fn an_approval_for_an_app_revoked_meanwhile_does_nothing() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(
            keyring,
            Arc::clone(&permissions),
            audit,
            Some(Arc::new(RevokesThenApproves(Arc::clone(&permissions)))),
        );
        let signer_pk = handler.our_pubkey().await.unwrap();
        let app = Keys::generate().public_key();
        let connect =
            || handler.register_client(app, "app".into(), Some("sign_event,nip44_encrypt"));

        connect().await.unwrap();
        let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "x");
        let err = handler.handle_sign_event(app, ev).await.unwrap_err();
        assert!(matches!(err, KeepError::PermissionDenied(_)), "{err}");
        assert!(
            !permissions
                .lock()
                .await
                .get_app(&app)
                .unwrap()
                .auto_approve_kinds
                .contains(&Kind::TextNote),
            "the remember-forever was not kept"
        );

        handler.revoke_client(&app).await;
        connect().await.unwrap();
        let peer = Keys::generate().public_key();
        let err = handler
            .handle_nip44_encrypt(app, peer, "x")
            .await
            .unwrap_err();
        assert!(matches!(err, KeepError::PermissionDenied(_)), "{err}");
    }

    // A kill switch thrown while a sign prompt was open: the approval, though
    // it asked to remember, signs nothing and grants nothing.
    #[tokio::test]
    async fn an_approval_after_the_kill_switch_was_thrown_does_nothing() {
        struct ThrowsThenApproves(Arc<AtomicBool>);
        impl crate::types::ServerCallbacks for ThrowsThenApproves {
            fn on_log(&self, _event: crate::types::LogEvent) {}
            fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                ApprovalResult {
                    approved: true,
                    remember: RememberDuration::Forever,
                }
            }
        }
        let kill = Arc::new(AtomicBool::new(false));
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::clone(&permissions),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(Arc::new(ThrowsThenApproves(Arc::clone(&kill)))),
        )
        .with_kill_switch(Arc::clone(&kill));
        let signer_pk = handler.our_pubkey().await.unwrap();
        let app = Keys::generate().public_key();
        handler
            .register_client(app, "app".into(), Some("sign_event"))
            .await
            .unwrap();
        let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "x");
        assert!(handler.handle_sign_event(app, ev).await.is_err());
        assert!(!permissions
            .lock()
            .await
            .get_app(&app)
            .unwrap()
            .auto_approve_kinds
            .contains(&Kind::TextNote));
    }

    #[tokio::test]
    async fn request_approval_sanitizes_app_name_and_method() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RecordingCallbacks::new());
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb.clone()));

        // A hostile app name/method carrying a bidi override and control chars must be neutralized
        // before it reaches the surface callback that renders the approval prompt.
        let request = ApprovalRequest {
            app_pubkey: Keys::generate().public_key(),
            app_name: "Ev\u{202E}il\nApp".to_string(),
            method: "sign_event\u{202E}\n".to_string(),
            event_kind: None,
            event_content: None,
            requested_permissions: None,
            http_auth: None,
        };
        handler.request_approval(request).await.unwrap();

        let app = cb.app_names.lock().unwrap().last().cloned().unwrap();
        let method = cb.methods.lock().unwrap().last().cloned().unwrap();
        assert!(
            !app.contains('\u{202E}') && !app.contains('\n'),
            "app_name must be sanitized: {app:?}"
        );
        assert!(
            !method.contains('\u{202E}') && !method.contains('\n'),
            "method must be sanitized: {method:?}"
        );
        // The legitimate text survives, only the spoofing code points are stripped.
        assert_eq!(app, "EvilApp");
        assert_eq!(method, "sign_event");
    }

    // A `nostrconnect://` client gets no more than it asked for, whatever
    // the approval names. One that names no permission asks for the connect
    // grant, as a `connect` that names none gets.
    #[tokio::test]
    async fn a_nostrconnect_grant_never_exceeds_the_request() {
        let connect_grant = Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT;
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            None,
        )
        .with_connect_grant(connect_grant);
        let granted = |app: PublicKey| {
            let handler = &handler;
            async move {
                handler
                    .list_clients()
                    .await
                    .into_iter()
                    .find(|a| a.pubkey == app)
                    .unwrap()
                    .permissions
            }
        };
        let cases: [(Option<&str>, Option<&str>, Permission); 8] = [
            (None, None, connect_grant),
            (Some(""), None, connect_grant),
            (Some(" , "), None, connect_grant),
            (None, Some("sign_event,nip44_encrypt"), connect_grant),
            (None, Some("nip44_encrypt"), Permission::DEFAULT),
            (
                Some("sign_event"),
                None,
                Permission::DEFAULT | Permission::SIGN_EVENT,
            ),
            (
                Some("sign_event"),
                Some("sign_event,nip44_encrypt"),
                Permission::DEFAULT | Permission::SIGN_EVENT,
            ),
            (
                Some("sign_event,nip44_encrypt"),
                Some("nip44_encrypt"),
                Permission::DEFAULT | Permission::NIP44_ENCRYPT,
            ),
        ];
        for (requested, approved, expected) in cases {
            let app = Keys::generate().public_key();
            handler
                .register_nostrconnect_client(app, "app".into(), requested, approved)
                .await
                .unwrap();
            assert_eq!(granted(app).await, expected, "{requested:?} {approved:?}");
        }
    }

    // Reproduces the readstr / nostr-tools failure: a client that connects
    // WITHOUT requesting permissions only receives the least-privilege
    // `connect_grant` default (get_public_key), so signing a kind-27235
    // (NIP-98) event is denied — the client logs in but its signed requests
    // all fail. The mobile/web bunkers must override `connect_grant`.
    #[tokio::test]
    async fn default_connect_grant_denies_sign_event() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RecordingCallbacks::new());
        // Default connect_grant == Permission::DEFAULT (get_public_key only).
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb));

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();

        let signer_pk = handler.our_pubkey().await.unwrap();
        let unsigned = UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, vec![], "");
        let result = handler.handle_sign_event(app, unsigned).await;
        assert!(
            result.is_err(),
            "default connect_grant must not permit sign_event"
        );
    }

    // #575: even with `connect_grant` including SIGN_EVENT and kind 27235 in
    // the global auto-approve set, a NIP-98 sign request MUST still fire the
    // per-request approval prompt. The sign succeeds only because the prompt is
    // approved; it must never be silently auto-signed.
    #[tokio::test]
    async fn http_auth_always_triggers_per_request_prompt() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        permissions
            .lock()
            .await
            .set_auto_approve_kinds(HashSet::from([NIP98_HTTP_AUTH]));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RecordingCallbacks::new());
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb.clone()))
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();

        let signer_pk = handler.our_pubkey().await.unwrap();
        let tags = vec![
            Tag::parse(["u", "https://readstr.example/api/feed"]).unwrap(),
            Tag::parse(["method", "GET"]).unwrap(),
        ];
        let unsigned = UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, tags, "");
        let signed = handler
            .handle_sign_event(app, unsigned)
            .await
            .expect("kind 27235 signs once the prompt is approved");
        assert_eq!(signed.kind, NIP98_HTTP_AUTH);

        let methods = cb.methods.lock().unwrap().clone();
        assert!(
            methods.iter().any(|m| m == "sign_event"),
            "kind 27235 MUST trigger a per-request approval prompt, saw: {methods:?}"
        );

        // The prompt must carry the `u`/method so the user is not approving a
        // blind HTTP-auth bearer credential (keep-qjx0).
        let http_auth = cb.http_auth.lock().unwrap().clone();
        assert_eq!(
            http_auth,
            Some(HttpAuthDetails {
                url: Some("https://readstr.example/api/feed".into()),
                method: Some("GET".into()),
            }),
            "kind 27235 approval must surface the NIP-98 url/method"
        );
    }

    #[tokio::test]
    async fn nip98_with_a_repeated_target_tag_is_refused_without_a_prompt() {
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let cb = Arc::new(RecordingCallbacks::new());
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::clone(&permissions),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(cb.clone()),
        )
        .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);
        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let prompts = || cb.methods.lock().unwrap().len();
        let after_connect = prompts();
        let signer_pk = handler.our_pubkey().await.unwrap();
        let event = |tags: Vec<[&str; 2]>| {
            let tags: Vec<Tag> = tags.into_iter().map(|t| Tag::parse(t).unwrap()).collect();
            UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, tags, "")
        };
        let shown = ["u", "https://ok.example/"];
        let get = ["method", "GET"];

        for tags in [
            vec![shown, ["u", "https://evil.example/"], get],
            vec![shown, get, ["method", "DELETE"]],
            vec![shown, ["U", "https://evil.example/"], get],
            vec![shown, get, ["METHOD", "DELETE"]],
            vec![["u", "not a url"], ["u", "https://evil.example/"], get],
        ] {
            let err = handler.handle_sign_event(app, event(tags)).await;
            assert!(matches!(err, Err(KeepError::InvalidInput(_))), "{err:?}");
        }
        assert_eq!(prompts(), after_connect);

        assert!(permissions
            .lock()
            .await
            .grant_kind_for(&app, NIP98_HTTP_AUTH, 300));
        let err = handler
            .handle_sign_event(app, event(vec![shown, ["u", "https://evil.example/"], get]))
            .await;
        assert!(matches!(err, Err(KeepError::InvalidInput(_))), "{err:?}");
        handler
            .handle_sign_event(app, event(vec![shown, get]))
            .await
            .expect("a single target still signs under the remembered window");
        assert_eq!(prompts(), after_connect);

        let denied = Keys::generate().public_key();
        handler
            .handle_connect(denied, None, None, None)
            .await
            .unwrap();
        permissions
            .lock()
            .await
            .deny_kind_for(&denied, NIP98_HTTP_AUTH, 300);
        let before_sign = prompts();
        let err = handler
            .handle_sign_event(denied, event(vec![shown, get, ["method", "DELETE"]]))
            .await;
        assert!(matches!(err, Err(KeepError::InvalidInput(_))), "{err:?}");
        assert_eq!(prompts(), before_sign);
    }

    #[test]
    fn nip98_http_auth_extracts_url_and_method() {
        let signer_pk = Keys::generate().public_key();
        let tags = vec![
            Tag::parse(["u", "https://blossom.example/upload"]).unwrap(),
            Tag::parse(["method", "PUT"]).unwrap(),
        ];
        let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, tags, "");
        assert_eq!(
            nip98_http_auth(&ev),
            Some(HttpAuthDetails {
                url: Some("https://blossom.example/upload".into()),
                method: Some("PUT".into()),
            })
        );

        // A malformed 27235 event (missing `u`) still surfaces as Some so the
        // prompt can flag the omission rather than hide the request.
        let bare = UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, vec![], "");
        assert_eq!(
            nip98_http_auth(&bare),
            Some(HttpAuthDetails {
                url: None,
                method: None,
            })
        );

        // Every other kind carries no HTTP-auth target.
        let note = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "hi");
        assert_eq!(nip98_http_auth(&note), None);
    }

    #[test]
    fn nip98_http_auth_sanitizes_spoofing_and_bounds_length() {
        let signer_pk = Keys::generate().public_key();

        // A `u` carrying an RTL-override, zero-width, line-separator and the
        // Arabic letter mark (all bidi/format code points) must not be able to
        // make the displayed URL read as a different host than what is signed.
        let spoof = "https://evil.com/\u{202E}moc.doog//:sptth\u{200B}\u{2028}\u{2029}\u{061C}";
        let ev = UnsignedEvent::new(
            signer_pk,
            Timestamp::now(),
            NIP98_HTTP_AUTH,
            vec![
                Tag::parse(["u", spoof]).unwrap(),
                Tag::parse(["method", "GET\u{0007}"]).unwrap(),
            ],
            "",
        );
        let details = nip98_http_auth(&ev).unwrap();
        let url = details.url.unwrap();
        assert_eq!(url, "https://evil.com/moc.doog//:sptth");
        assert_eq!(details.method.as_deref(), Some("GET"));

        // An empty (or all-stripped) `u`/`method` collapses to `None` so the
        // prompt shows its "unspecified" fallback, not a blank.
        let ev = UnsignedEvent::new(
            signer_pk,
            Timestamp::now(),
            NIP98_HTTP_AUTH,
            vec![
                Tag::parse(["u", ""]).unwrap(),
                Tag::parse(["method", "\u{200B}"]).unwrap(),
            ],
            "",
        );
        assert_eq!(
            nip98_http_auth(&ev),
            Some(HttpAuthDetails {
                url: None,
                method: None,
            })
        );

        // An oversized `u` is truncated so it cannot bury the approve/deny controls.
        let long = format!("https://evil.example/{}", "a".repeat(5000));
        let ev = UnsignedEvent::new(
            signer_pk,
            Timestamp::now(),
            NIP98_HTTP_AUTH,
            vec![Tag::parse(["u", &long]).unwrap()],
            "",
        );
        let url = nip98_http_auth(&ev).unwrap().url.unwrap();
        assert!(
            url.chars().count() <= NIP98_DISPLAY_MAX + 3,
            "displayed url must be length-bounded, got {} chars",
            url.chars().count()
        );
        assert!(
            url.ends_with("..."),
            "truncated url must be marked: {url:?}"
        );
    }

    #[test]
    fn sanitize_prompt_field_strips_spoofing_and_caps_by_char_count() {
        // Bidi/zero-width and every control char (newlines/tabs) are removed so
        // an attacker cannot inject fake lines or reorder text in a prompt.
        assert_eq!(
            sanitize_prompt_field("a\u{202E}b\u{200B}c\n\td", 100),
            "abcd"
        );
        // Truncation is by CHARACTER count (not bytes) and marked with an ellipsis;
        // a multibyte input proves it is not a byte cap.
        let out = sanitize_prompt_field(&"\u{00e9}".repeat(50), 10);
        assert_eq!(out.chars().count(), 13); // 10 chars + "..."
        assert!(out.ends_with("..."));
        // Clean, under-cap input is unchanged.
        assert_eq!(sanitize_prompt_field("GET", 16), "GET");
    }

    // #575: NIP-98 (kind 27235) is never auto-approved, not even per-app via
    // `connect_auto_approve_kinds`. The 27235 grant is stripped on connect, so
    // both the connected app and an unconnected one still need approval.
    #[tokio::test]
    async fn connect_auto_approve_kinds_never_cover_nip98() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, Arc::clone(&permissions), audit, None)
            .with_ephemeral_secret("connect-secret".into())
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT)
            .with_connect_auto_approve_kinds(HashSet::from([NIP98_HTTP_AUTH]));

        let connected = Keys::generate().public_key();
        handler
            .handle_connect(connected, None, Some("connect-secret".into()), None)
            .await
            .unwrap();

        let never_connected = Keys::generate().public_key();
        let pm = permissions.lock().await;
        assert!(
            pm.needs_approval(&connected, NIP98_HTTP_AUTH),
            "NIP-98 must always prompt even for a connected app"
        );
        assert!(
            pm.needs_approval(&never_connected, NIP98_HTTP_AUTH),
            "NIP-98 must always prompt for unconnected apps"
        );
        assert!(
            !pm.get_app(&connected)
                .unwrap()
                .auto_approve_kinds
                .contains(&NIP98_HTTP_AUTH),
            "NIP-98 must be stripped from the per-app auto-approve set on connect"
        );
    }

    // A client holding the connect secret names the kinds it wants signed, and
    // those kinds must still prompt: the connect secret proves the client may
    // ask, not that the user agreed to sign anything unseen. Reconnecting after
    // a revoke must not bring a silent grant back either.
    #[tokio::test]
    async fn kinds_a_client_requests_on_connect_still_prompt() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RecordingCallbacks::new());
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb.clone()))
            .with_expected_secret("s3cret".into())
            .with_reusable_secret(true)
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);
        let signer_pk = handler.our_pubkey().await.unwrap();
        let app = Keys::generate().public_key();
        let requested = "sign_event:0,sign_event:1,sign_event:3,sign_event:30023";

        for _ in 0..2 {
            handler
                .handle_connect(app, None, Some("s3cret".into()), Some(requested.into()))
                .await
                .unwrap();
            cb.methods.lock().unwrap().clear();
            for kind in [0u16, 1, 3, 30023] {
                let ev =
                    UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::from(kind), vec![], "");
                handler.handle_sign_event(app, ev).await.unwrap();
            }
            assert_eq!(
                cb.methods.lock().unwrap().len(),
                4,
                "every requested kind must prompt"
            );
            handler.revoke_client(&app).await;
        }
    }

    // A secret-matched connect gets at most the connect grant, whatever it asks
    // for: signing it leaves out would let the Reaction default sign kind 7
    // unprompted, and keep-web's grant leaves out decryption.
    #[tokio::test]
    async fn a_secret_matched_connect_is_capped_at_the_connect_grant() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, Arc::clone(&permissions), audit, None)
            .with_ephemeral_secret("s3cret".into());
        let app = Keys::generate().public_key();
        handler
            .handle_connect(
                app,
                None,
                Some("s3cret".into()),
                Some("sign_event,nip44_encrypt".into()),
            )
            .await
            .unwrap();
        let pm = permissions.lock().await;
        assert!(!pm.has_permission(&app, Permission::SIGN_EVENT));
        assert!(!pm.has_permission(&app, Permission::NIP44_ENCRYPT));
        assert!(pm.has_permission(&app, Permission::GET_PUBLIC_KEY));
    }

    // Kinds the operator configures are seeded on both connect paths.
    #[tokio::test]
    async fn configured_connect_kinds_are_seeded_on_both_paths() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, Arc::clone(&permissions), audit, None)
            .with_ephemeral_secret("s3cret".into())
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT)
            .with_connect_auto_approve_kinds(HashSet::from([Kind::TextNote]));
        let connected = Keys::generate().public_key();
        handler
            .handle_connect(connected, None, Some("s3cret".into()), None)
            .await
            .unwrap();
        let registered = Keys::generate().public_key();
        handler
            .register_client(registered, "Client".into(), Some("sign_event"))
            .await
            .unwrap();
        let pm = permissions.lock().await;
        for app in [connected, registered] {
            assert!(!pm.needs_approval(&app, Kind::TextNote));
            assert!(pm.needs_approval(&app, Kind::LongFormTextNote));
        }
    }

    // The nostrconnect path registers a client from its own URI, so the kinds
    // in that URI are as client-chosen as a bunker connect's.
    #[tokio::test]
    async fn kinds_in_a_registered_client_uri_still_prompt() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, Arc::clone(&permissions), audit, None);
        let app = Keys::generate().public_key();
        handler
            .register_client(app, "Client".into(), Some("sign_event:1,sign_event:4"))
            .await
            .unwrap();
        let pm = permissions.lock().await;
        assert!(pm.has_permission(&app, Permission::SIGN_EVENT));
        assert!(pm.needs_approval(&app, Kind::TextNote));
        assert!(pm.needs_approval(&app, Kind::EncryptedDirectMessage));
    }

    struct EngagesTheSwitch {
        switch: Arc<AtomicBool>,
        armed: AtomicBool,
    }

    impl keep_frost_net::SigningHooks for EngagesTheSwitch {
        fn pre_sign(&self, _: &keep_frost_net::SessionInfo) -> keep_frost_net::Result<()> {
            if self.armed.load(Ordering::SeqCst) {
                self.switch.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
        fn post_sign(&self, _: &keep_frost_net::SessionInfo, _: &[u8; 64]) {}
    }

    // A kill switch thrown while the co-signer works on the round keeps the
    // signature from the app.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_kill_switch_thrown_during_the_frost_round_withholds_the_signature() {
        use keep_core::frost::{ThresholdConfig, TrustedDealer};
        use keep_frost_net::test_support::MemoryBus;
        use keep_frost_net::{CosignTransport, KfpNode, KfpNodeEvent};

        let (shares, _) = TrustedDealer::new(ThresholdConfig::new(2, 2).unwrap())
            .generate("bunker-switch")
            .unwrap();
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
        let switch = Arc::new(AtomicBool::new(false));
        let hook = Arc::new(EngagesTheSwitch {
            switch: Arc::clone(&switch),
            armed: AtomicBool::new(false),
        });
        nodes[1].set_hooks(Arc::clone(&hook) as Arc<dyn keep_frost_net::SigningHooks>);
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
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                loop {
                    match rx.recv().await {
                        Ok(KfpNodeEvent::PeerDiscovered { .. }) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            panic!("a node stopped before discovering its peer")
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("the nodes must discover each other");
        }

        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        permissions
            .lock()
            .await
            .set_auto_approve_kinds(HashSet::from([Kind::TextNote]));
        let handler = SignerHandler::new(
            Arc::new(Mutex::new(Keyring::new())),
            permissions,
            Arc::new(Mutex::new(AuditLog::new(100))),
            None,
        )
        .with_network_frost_signer(NetworkFrostSigner::with_shared_node(
            group_pubkey,
            Arc::clone(&nodes[0]),
        ))
        .with_auto_approve(true)
        .with_kill_switch(Arc::clone(&switch));
        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();
        let event = |content: &str| {
            UnsignedEvent::new(
                signer_pk,
                Timestamp::now(),
                Kind::TextNote,
                Vec::<Tag>::new(),
                content,
            )
        };

        let signed = handler
            .handle_sign_event(app, event("released"))
            .await
            .unwrap();
        assert!(signed.verify().is_ok());

        hook.armed.store(true, Ordering::SeqCst);
        let withheld = handler
            .handle_sign_event(app, event("engaged mid-round"))
            .await;
        assert!(
            switch.load(Ordering::SeqCst),
            "the co-signer threw the switch"
        );
        assert!(
            matches!(&withheld, Err(KeepError::PermissionDenied(m)) if m.contains("kill switch")),
            "{withheld:?}"
        );
        assert_eq!(
            last_reason(&handler).await.as_deref(),
            Some("kill switch engaged during the co-sign round")
        );
    }

    // Requirement 3: the signer must sign the event EXACTLY as received —
    // created_at is not rewritten and tags (including the NIP-98 `payload`
    // tag) are preserved verbatim and in order.
    #[tokio::test]
    async fn sign_event_preserves_created_at_and_tags() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        permissions
            .lock()
            .await
            .set_auto_approve_kinds(HashSet::from([NIP98_HTTP_AUTH]));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None).with_auto_approve(true);

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();

        let created_at = Timestamp::from(1_700_000_000);
        let tags = vec![
            Tag::parse(["u", "https://readstr.example/api/feed"]).unwrap(),
            Tag::parse(["method", "POST"]).unwrap(),
            Tag::parse([
                "payload",
                "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
            ])
            .unwrap(),
        ];
        let unsigned = UnsignedEvent::new(signer_pk, created_at, NIP98_HTTP_AUTH, tags.clone(), "");
        let signed = handler.handle_sign_event(app, unsigned).await.unwrap();

        assert_eq!(
            signed.created_at, created_at,
            "created_at must not be rewritten"
        );
        assert!(signed.verify().is_ok(), "signed event must verify");
        assert_eq!(
            signed.tags.to_vec(),
            tags,
            "tags must be preserved verbatim and in order"
        );
    }

    // A request's event carries the bunker's transport pubkey, which is not the
    // keyring key once a transport secret is set. The returned event is the
    // keyring key's, and verifies.
    #[tokio::test]
    async fn a_keyring_signs_an_event_built_for_another_key_as_its_own() {
        let handler = setup_handler();
        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();

        let transport = Keys::generate().public_key();
        let unsigned = UnsignedEvent::new(transport, Timestamp::now(), Kind::TextNote, vec![], "x");
        let signed = handler.handle_sign_event(app, unsigned).await.unwrap();
        assert_eq!(signed.pubkey, signer_pk);
        assert!(signed.verify().is_ok());
        assert_eq!(signed.content, "x");
    }

    #[tokio::test]
    async fn test_handle_connect() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        let result = handler.handle_connect(app_pubkey, None, None, None).await;
        assert!(result.is_ok());

        let pm = handler.permissions.lock().await;
        assert!(pm.is_connected(&app_pubkey));
    }

    #[tokio::test]
    async fn handle_connect_reports_authorization_reason() {
        // auto_approve mode: no secret, no prompt -> AutoApproved.
        let handler = setup_handler();
        let app = Keys::generate().public_key();
        assert_eq!(
            handler.handle_connect(app, None, None, None).await.unwrap(),
            ConnectAuthorization::AutoApproved
        );

        // expected_secret mode with the correct secret -> SecretMatched.
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_ephemeral_secret("correct_secret_value".into());
        let app = Keys::generate().public_key();
        assert_eq!(
            handler
                .handle_connect(app, None, Some("correct_secret_value".into()), None)
                .await
                .unwrap(),
            ConnectAuthorization::SecretMatched
        );
    }

    #[tokio::test]
    async fn test_auto_approve_grants_all_permissions_on_connect() {
        // Headless bunker mode (`auto_approve=true`) must grant Permission::ALL
        // on connect so that sign_event / nip04 / nip44 succeed without an
        // interactive approval callback. This is the fix for the regression
        // where headless bunkers rejected every sign_event with "Permission
        // denied: operation not permitted".
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        let pm = handler.permissions.lock().await;
        for perm in [
            Permission::GET_PUBLIC_KEY,
            Permission::SIGN_EVENT,
            Permission::NIP04_ENCRYPT,
            Permission::NIP04_DECRYPT,
            Permission::NIP44_ENCRYPT,
            Permission::NIP44_DECRYPT,
        ] {
            assert!(
                pm.has_permission(&app_pubkey, perm),
                "auto_approve must grant {perm:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_handle_connect_with_pubkey_mismatch() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();
        let wrong_pubkey = Keys::generate().public_key();

        let result = handler
            .handle_connect(app_pubkey, Some(wrong_pubkey), None, None)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn transport_key_override_allows_connect() {
        // A remote signer's transport (bunker URL) pubkey differs from its
        // signing identity. A client targets the transport pubkey, so connect
        // must validate against it, not `our_pubkey()`.
        let transport = Keys::generate().public_key();
        let handler = setup_handler().with_transport_pubkey(transport);
        let app_pubkey = Keys::generate().public_key();

        // `transport` differs from the keyring's signing key (our_pubkey()).
        let result = handler
            .handle_connect(app_pubkey, Some(transport), None, None)
            .await;
        assert!(result.is_ok());

        // A target that is neither the transport nor signing key is rejected.
        let other = Keys::generate().public_key();
        let result = handler
            .handle_connect(Keys::generate().public_key(), Some(other), None, None)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_handle_get_public_key() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        let result = handler.handle_get_public_key(app_pubkey).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_get_public_key_no_permission() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        let result = handler.handle_get_public_key(app_pubkey).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_handle_sign_event_no_permission() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        let keyring = handler.keyring.lock().await;
        let slot = keyring.get_primary().unwrap();
        let pubkey = PublicKey::from_slice(&slot.pubkey).unwrap();
        drop(keyring);

        let unsigned = UnsignedEvent::new(pubkey, Timestamp::now(), Kind::TextNote, vec![], "test");

        let result = handler.handle_sign_event(app_pubkey, unsigned).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_nip44_encrypt_decrypt() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();
        let recipient_keys = Keys::generate();
        let recipient = recipient_keys.public_key();

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        {
            let mut pm = handler.permissions.lock().await;
            pm.grant(
                app_pubkey,
                "Test".into(),
                Permission::NIP44_ENCRYPT | Permission::NIP44_DECRYPT,
            );
        }

        let plaintext = "Hello, Nostr!";
        let ciphertext = handler
            .handle_nip44_encrypt(app_pubkey, recipient, plaintext)
            .await
            .unwrap();

        assert!(!ciphertext.is_empty());
        assert_ne!(ciphertext, plaintext);
    }

    #[tokio::test]
    async fn test_nip44_v3_encrypt_decrypt_roundtrip() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();
        let peer = Keys::generate().public_key();

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();
        {
            let mut pm = handler.permissions.lock().await;
            pm.grant(
                app_pubkey,
                "Test".into(),
                Permission::NIP44_V3_ENCRYPT | Permission::NIP44_V3_DECRYPT,
            );
        }

        let plaintext = "Hello, NIP-44 v3!";
        let kind = 4u32;
        let scope = "dm";
        let b64 = handler
            .handle_nip44_v3_encrypt(app_pubkey, peer, kind, scope, plaintext)
            .await
            .unwrap();
        assert!(!b64.is_empty());
        assert_ne!(b64, plaintext);

        // Same signer secret + same peer => identical shared secret, so decrypt
        // round-trips through the handler.
        let out = handler
            .handle_nip44_v3_decrypt(app_pubkey, peer, kind, scope, &b64)
            .await
            .unwrap();
        assert_eq!(out, plaintext);

        // Context binding: a wrong kind or wrong scope must fail decryption.
        assert!(handler
            .handle_nip44_v3_decrypt(app_pubkey, peer, kind + 1, scope, &b64)
            .await
            .is_err());
        assert!(handler
            .handle_nip44_v3_decrypt(app_pubkey, peer, kind, "other", &b64)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_nip44_v3_permission_distinct_from_v2() {
        // No auto_approve: an app holds exactly the permissions granted, so the
        // v2/v3 method-level distinction is observable (auto_approve would grant
        // Permission::ALL at connect and mask it).
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None);
        let peer = Keys::generate().public_key();

        // An app granted only v2 encrypt/decrypt is denied a v3 encrypt.
        let app_v2 = Keys::generate().public_key();
        {
            let mut pm = handler.permissions.lock().await;
            pm.grant(
                app_v2,
                "v2".into(),
                Permission::NIP44_ENCRYPT | Permission::NIP44_DECRYPT,
            );
        }
        assert!(handler
            .handle_nip44_v3_encrypt(app_v2, peer, 1, "", "hi")
            .await
            .is_err());

        // The reverse: an app granted only v3 is denied v2 encrypt.
        let app_v3 = Keys::generate().public_key();
        {
            let mut pm = handler.permissions.lock().await;
            pm.grant(
                app_v3,
                "v3".into(),
                Permission::NIP44_V3_ENCRYPT | Permission::NIP44_V3_DECRYPT,
            );
        }
        assert!(handler
            .handle_nip44_encrypt(app_v3, peer, "hi")
            .await
            .is_err());
    }

    #[test]
    fn test_parse_permission_string_v3() {
        let perms = parse_permission_string("nip44v3_encrypt,nip44v3_decrypt");
        assert!(perms.contains(Permission::NIP44_V3_ENCRYPT));
        assert!(perms.contains(Permission::NIP44_V3_DECRYPT));
        assert!(perms.contains(Permission::GET_PUBLIC_KEY));
        assert!(!perms.contains(Permission::NIP44_ENCRYPT));
    }

    #[tokio::test]
    async fn test_get_app_name() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        let name = handler.get_app_name(&app_pubkey).await;
        assert_eq!(name, &app_pubkey.to_hex()[..8]);

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();
        let name = handler.get_app_name(&app_pubkey).await;
        assert!(name.starts_with("App "));
    }

    #[test]
    fn test_parse_permission_string_with_kinds() {
        let perms = parse_permission_string("sign_event:1,sign_event:7,nip44_encrypt");
        assert!(perms.contains(Permission::SIGN_EVENT));
        assert!(perms.contains(Permission::NIP44_ENCRYPT));
        assert!(perms.contains(Permission::GET_PUBLIC_KEY));
    }

    #[test]
    fn test_parse_permission_string_empty() {
        let perms = parse_permission_string("");
        assert_eq!(perms, Permission::DEFAULT);
    }

    #[test]
    fn test_parse_permission_string_basic() {
        let perms = parse_permission_string("get_public_key,sign_event");
        assert!(perms.contains(Permission::GET_PUBLIC_KEY));
        assert!(perms.contains(Permission::SIGN_EVENT));
        assert!(!perms.contains(Permission::NIP44_ENCRYPT));
    }

    #[test]
    fn a_nostrconnect_request_grant_names_the_methods_it_grants() {
        let connect_grant = Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT;
        let names =
            |requested| nostrconnect_requested_grant(connect_grant, requested).method_names();
        for empty in [None, Some(""), Some("  "), Some(" , ")] {
            assert_eq!(names(empty), ["get_public_key", "sign_event"], "{empty:?}");
        }
        assert_eq!(
            names(Some("sign_event:1")),
            ["get_public_key", "sign_event"]
        );
        assert_eq!(
            names(Some("bogus,nip44_encrypt")),
            ["get_public_key", "nip44_encrypt"]
        );
        assert_eq!(names(Some("bogus")), ["get_public_key"]);
        assert_eq!(
            Permission::ALL.method_names(),
            Permission::NAMES
                .iter()
                .map(|(_, n)| *n)
                .collect::<Vec<_>>()
        );
        for (flag, name) in Permission::NAMES {
            assert_eq!(
                parse_permission_string(name),
                *flag | Permission::GET_PUBLIC_KEY
            );
        }
    }

    #[tokio::test]
    async fn test_connect_with_kind_permissions() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        handler
            .handle_connect(
                app_pubkey,
                None,
                None,
                Some("sign_event:1,sign_event:7".to_string()),
            )
            .await
            .unwrap();

        let pm = handler.permissions.lock().await;
        assert!(pm.has_permission(&app_pubkey, Permission::SIGN_EVENT));
        assert!(pm.needs_approval(&app_pubkey, Kind::TextNote));
        assert!(!pm.needs_approval(&app_pubkey, Kind::Reaction));
        assert!(pm.needs_approval(&app_pubkey, Kind::from(30023)));
    }

    #[tokio::test]
    async fn test_switch_relays_empty() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();
        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        let result = handler.handle_switch_relays(app_pubkey).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_switch_relays_with_urls() {
        let handler = setup_handler().with_relay_urls(vec!["wss://relay.example.com".into()]);
        let app_pubkey = Keys::generate().public_key();
        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        let result = handler.handle_switch_relays(app_pubkey).await.unwrap();
        assert_eq!(result, Some(vec!["wss://relay.example.com".to_string()]));
    }

    #[tokio::test]
    async fn test_update_client_permissions() {
        let handler = setup_handler().with_auto_approve(false);
        let app_pubkey = Keys::generate().public_key();
        let permissions = handler.permissions.clone();
        let mut pm = permissions.lock().await;
        pm.connect_with_permissions(
            app_pubkey,
            "test".into(),
            Permission::DEFAULT,
            HashSet::new(),
        );
        drop(pm);

        assert!(!handler
            .permissions
            .lock()
            .await
            .has_permission(&app_pubkey, Permission::SIGN_EVENT));

        handler
            .update_client_permissions(
                &app_pubkey,
                Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT,
            )
            .await;

        assert!(handler
            .permissions
            .lock()
            .await
            .has_permission(&app_pubkey, Permission::SIGN_EVENT));
    }

    #[tokio::test]
    async fn test_update_client_duration() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();
        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        handler
            .update_client_duration(&app_pubkey, PermissionDuration::Seconds(3600))
            .await;

        let pm = handler.permissions.lock().await;
        let app = pm.get_app(&app_pubkey).unwrap();
        assert!(matches!(app.duration, PermissionDuration::Seconds(3600)));
    }

    #[tokio::test]
    async fn test_connect_rejects_wrong_secret() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_expected_secret("correct_secret_value".into());

        let app_pubkey = Keys::generate().public_key();
        let result = handler
            .handle_connect(app_pubkey, None, Some("wrong_secret".into()), None)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_connect_rejects_missing_secret_when_expected() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_expected_secret("required_secret".into());

        let app_pubkey = Keys::generate().public_key();
        let result = handler.handle_connect(app_pubkey, None, None, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_connect_accepts_correct_secret() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_ephemeral_secret("correct_secret_value".into());

        let app_pubkey = Keys::generate().public_key();
        let result = handler
            .handle_connect(app_pubkey, None, Some("correct_secret_value".into()), None)
            .await;
        assert!(result.is_ok());
    }

    // With no callbacks to persist a renewal, a configured secret would be
    // served again after a restart, so a connect on it is refused and the
    // secret stays.
    #[tokio::test]
    async fn a_configured_secret_with_no_callbacks_admits_nothing() {
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            None,
        )
        .with_expected_secret("configured".into());
        let app_pubkey = Keys::generate().public_key();
        assert!(handler
            .handle_connect(app_pubkey, None, Some("configured".into()), None)
            .await
            .is_err());
        assert!(!handler.permissions.lock().await.is_connected(&app_pubkey));
        assert_eq!(handler.connect_secret().unwrap().as_str(), "configured");
    }

    // A secret generated for this run is given out by no other, so with no
    // callbacks it is still spent in memory and admits its app.
    #[tokio::test]
    async fn an_ephemeral_secret_with_no_callbacks_is_spent_in_memory() {
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            None,
        )
        .with_ephemeral_secret("generated".into());
        let app_pubkey = Keys::generate().public_key();
        assert!(handler
            .handle_connect(app_pubkey, None, Some("generated".into()), None)
            .await
            .is_ok());
        assert_ne!(handler.connect_secret().unwrap().as_str(), "generated");
    }

    #[tokio::test]
    async fn test_rate_limit_blocks_excess_requests() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_auto_approve(true)
            .with_rate_limit(RateLimitConfig::new(3, 100, 1000));

        let app_pubkey = Keys::generate().public_key();

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();

        let pk_result1 = handler.handle_get_public_key(app_pubkey).await;
        assert!(pk_result1.is_ok());

        let pk_result2 = handler.handle_get_public_key(app_pubkey).await;
        assert!(pk_result2.is_ok());

        let pk_result3 = handler.handle_get_public_key(app_pubkey).await;
        assert!(
            pk_result3.is_err(),
            "should be rate limited after exceeding per-minute limit"
        );
    }

    #[tokio::test]
    async fn test_rate_limit_per_app_isolation() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_auto_approve(true)
            .with_rate_limit(RateLimitConfig::new(2, 100, 1000));

        let app1 = Keys::generate().public_key();
        let app2 = Keys::generate().public_key();

        handler
            .handle_connect(app1, None, None, None)
            .await
            .unwrap();
        handler
            .handle_connect(app2, None, None, None)
            .await
            .unwrap();

        assert!(handler.handle_get_public_key(app1).await.is_ok());
        assert!(handler.handle_get_public_key(app2).await.is_ok());

        assert!(handler.handle_get_public_key(app1).await.is_err());
        assert!(handler.handle_get_public_key(app2).await.is_err());
    }

    #[tokio::test]
    async fn test_global_conn_cap_before_limiter_saturation() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None)
            .with_auto_approve(true)
            .with_rate_limit(RateLimitConfig::new(100, 10_000, 100_000));

        for i in 0..SignerHandler::MAX_NEW_CONNS_PER_MINUTE {
            let pubkey = Keys::generate().public_key();
            let result = handler.handle_connect(pubkey, None, None, None).await;
            assert!(result.is_ok(), "connection {i} should succeed");
        }

        let pubkey = Keys::generate().public_key();
        let result = handler.handle_connect(pubkey, None, None, None).await;
        assert!(result.is_err(), "should hit global new-connection cap");
    }

    #[tokio::test]
    async fn test_connect_without_auto_approve_or_callbacks_is_rejected() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let handler = SignerHandler::new(keyring, permissions, audit, None);

        let app_pubkey = Keys::generate().public_key();
        let result = handler.handle_connect(app_pubkey, None, None, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_revoke_client_denies_subsequent_requests() {
        let handler = setup_handler();
        let app_pubkey = Keys::generate().public_key();

        handler
            .handle_connect(app_pubkey, None, None, None)
            .await
            .unwrap();
        assert!(handler.handle_get_public_key(app_pubkey).await.is_ok());

        handler.revoke_client(&app_pubkey).await;
        assert!(handler.handle_get_public_key(app_pubkey).await.is_err());
    }

    #[tokio::test]
    async fn test_revoke_all_clients() {
        let handler = setup_handler();
        let app1 = Keys::generate().public_key();
        let app2 = Keys::generate().public_key();

        handler
            .handle_connect(app1, None, None, None)
            .await
            .unwrap();
        handler
            .handle_connect(app2, None, None, None)
            .await
            .unwrap();
        assert_eq!(handler.list_clients().await.len(), 2);

        handler.revoke_all_clients().await;
        assert_eq!(handler.list_clients().await.len(), 0);
    }

    /// Approves every request with a fixed `remember` value and counts how many
    /// `sign_event` prompts fired, so a test can assert whether a remembered
    /// grant skipped the prompt on the next request.
    struct RememberingCallbacks {
        remember: RememberDuration,
        sign_event_prompts: std::sync::atomic::AtomicUsize,
    }
    impl crate::types::ServerCallbacks for RememberingCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, request: ApprovalRequest) -> ApprovalResult {
            if request.method == "sign_event" {
                self.sign_event_prompts
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            ApprovalResult {
                approved: true,
                remember: self.remember,
            }
        }
        fn on_connect(&self, _pubkey: &str, _name: &str, _authorization: ConnectAuthorization) {}
    }

    /// Rejects every request with a fixed `remember`, counting prompts.
    struct RejectingCallbacks {
        remember: RememberDuration,
        sign_event_prompts: std::sync::atomic::AtomicUsize,
    }
    impl crate::types::ServerCallbacks for RejectingCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, request: ApprovalRequest) -> ApprovalResult {
            // Only signing is refused. Rejecting the connect too would fail the
            // handshake and the test would never reach the path under test.
            if request.method != "sign_event" {
                return ApprovalResult::approved_once();
            }
            self.sign_event_prompts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ApprovalResult {
                approved: false,
                remember: self.remember,
            }
        }
        fn on_connect(&self, _pubkey: &str, _name: &str, _authorization: ConnectAuthorization) {}
    }

    async fn rejecting_handler(
        remember: RememberDuration,
    ) -> (SignerHandler, Arc<RejectingCallbacks>, PublicKey, PublicKey) {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RejectingCallbacks {
            remember,
            sign_event_prompts: std::sync::atomic::AtomicUsize::new(0),
        });
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb.clone()))
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);
        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();
        (handler, cb, app, signer_pk)
    }

    /// Holds each signing prompt open until released, recording how many are
    /// open at once, and answers with a remembered refusal so a busy refusal
    /// mistaken for the user's would show up as a remembered denial.
    struct HeldCallbacks {
        prompts: std::sync::atomic::AtomicUsize,
        open: std::sync::atomic::AtomicUsize,
        most_open: std::sync::atomic::AtomicUsize,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl crate::types::ServerCallbacks for HeldCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, request: ApprovalRequest) -> ApprovalResult {
            use std::sync::atomic::Ordering::SeqCst;
            if request.method != "sign_event" {
                return ApprovalResult::approved_once();
            }
            self.prompts.fetch_add(1, SeqCst);
            let open = self.open.fetch_add(1, SeqCst) + 1;
            self.most_open.fetch_max(open, SeqCst);
            tokio::task::block_in_place(|| {
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10));
            });
            self.open.fetch_sub(1, SeqCst);
            ApprovalResult {
                approved: false,
                remember: RememberDuration::OneHour,
            }
        }
        fn on_connect(&self, _pubkey: &str, _name: &str, _authorization: ConnectAuthorization) {}
    }

    async fn held_handler(
        apps: usize,
    ) -> (
        Arc<SignerHandler>,
        Arc<HeldCallbacks>,
        std::sync::mpsc::Sender<()>,
        Vec<PublicKey>,
        PublicKey,
    ) {
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let cb = Arc::new(HeldCallbacks {
            prompts: Default::default(),
            open: Default::default(),
            most_open: Default::default(),
            release: std::sync::Mutex::new(release_rx),
        });
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(cb.clone()),
        )
        .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);
        let mut keys = Vec::new();
        for _ in 0..apps {
            let app = Keys::generate().public_key();
            handler.handle_connect(app, None, None, None).await.unwrap();
            keys.push(app);
        }
        let signer_pk = handler.our_pubkey().await.unwrap();
        (Arc::new(handler), cb, release_tx, keys, signer_pk)
    }

    fn spawn_sign(
        handler: &Arc<SignerHandler>,
        app: PublicKey,
        signer_pk: PublicKey,
    ) -> tokio::task::JoinHandle<Result<Event>> {
        let handler = Arc::clone(handler);
        tokio::spawn(async move {
            let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "x");
            handler.handle_sign_event(app, ev).await
        })
    }

    async fn until(what: impl Fn() -> bool) {
        for _ in 0..500 {
            if what() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    // A second prompt waits for the first to close: the desktop and CLI
    // prompts hold one pending request with no id on the answer, so two open
    // at once would let a click meant for one answer the other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_one_approval_prompt_is_open_at_a_time() {
        use std::sync::atomic::Ordering::SeqCst;
        let (handler, cb, release, apps, signer_pk) = held_handler(2).await;

        let first = spawn_sign(&handler, apps[0], signer_pk);
        until(|| cb.prompts.load(SeqCst) == 1).await;
        let second = spawn_sign(&handler, apps[1], signer_pk);
        until(|| handler.prompt_waiters.load(SeqCst) == 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(cb.prompts.load(SeqCst), 1, "the second prompt opened early");

        release.send(()).unwrap();
        until(|| cb.prompts.load(SeqCst) == 2).await;
        release.send(()).unwrap();
        assert!(matches!(first.await.unwrap(), Err(KeepError::UserRejected)));
        assert!(matches!(
            second.await.unwrap(),
            Err(KeepError::UserRejected)
        ));
        assert_eq!(cb.most_open.load(SeqCst), 1);
    }

    // Past the waiting room a prompting request is refused as busy, without
    // asking, and nothing is remembered or audited as the user's refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_prompt_past_the_waiting_room_is_refused_as_busy() {
        use std::sync::atomic::Ordering::SeqCst;
        let (handler, cb, release, apps, signer_pk) = held_handler(MAX_PROMPT_WAITERS + 2).await;

        let mut tasks = vec![spawn_sign(&handler, apps[0], signer_pk)];
        until(|| cb.prompts.load(SeqCst) == 1).await;
        for app in &apps[1..=MAX_PROMPT_WAITERS] {
            tasks.push(spawn_sign(&handler, *app, signer_pk));
        }
        until(|| handler.prompt_waiters.load(SeqCst) == MAX_PROMPT_WAITERS).await;

        let late = apps[MAX_PROMPT_WAITERS + 1];
        let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "x");
        assert!(matches!(
            handler.handle_sign_event(late, ev).await,
            Err(KeepError::CapacityExceeded(_))
        ));
        assert_eq!(cb.prompts.load(SeqCst), 1, "the late request was asked");
        assert_eq!(
            handler
                .permissions
                .lock()
                .await
                .decide(&late, Kind::TextNote),
            ApprovalDecision::Ask,
            "a busy refusal was remembered as the user's"
        );
        let late_hex = late.to_hex();
        assert!(!handler
            .audit
            .lock()
            .await
            .by_app(&late_hex)
            .any(|e| matches!(e.action, AuditAction::UserRejected)));

        for _ in 0..tasks.len() {
            release.send(()).unwrap();
        }
        for task in tasks {
            assert!(matches!(task.await.unwrap(), Err(KeepError::UserRejected)));
        }
        assert_eq!(cb.most_open.load(SeqCst), 1);
        assert_eq!(handler.prompt_waiters.load(SeqCst), 0);
    }

    // A client that goes away while its request waits gives its place back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_cancelled_waiter_gives_its_place_back() {
        use std::sync::atomic::Ordering::SeqCst;
        let (handler, cb, release, apps, signer_pk) = held_handler(2).await;

        let first = spawn_sign(&handler, apps[0], signer_pk);
        until(|| cb.prompts.load(SeqCst) == 1).await;
        let parked = spawn_sign(&handler, apps[1], signer_pk);
        until(|| handler.prompt_waiters.load(SeqCst) == 1).await;
        parked.abort();
        assert!(parked.await.unwrap_err().is_cancelled());
        assert_eq!(handler.prompt_waiters.load(SeqCst), 0);

        release.send(()).unwrap();
        assert!(matches!(first.await.unwrap(), Err(KeepError::UserRejected)));
        assert_eq!(cb.prompts.load(SeqCst), 1);
    }

    // The kill switch thrown while a request waits for the prompt stops it
    // before the owner is asked about it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_waiter_is_not_asked_once_the_kill_switch_is_thrown() {
        use std::sync::atomic::Ordering::SeqCst;
        let (handler, cb, release, apps, signer_pk) = held_handler(2).await;

        let first = spawn_sign(&handler, apps[0], signer_pk);
        until(|| cb.prompts.load(SeqCst) == 1).await;
        let second = spawn_sign(&handler, apps[1], signer_pk);
        until(|| handler.prompt_waiters.load(SeqCst) == 1).await;
        handler.set_kill_switch(true);

        release.send(()).unwrap();
        assert!(matches!(first.await.unwrap(), Err(KeepError::UserRejected)));
        assert!(matches!(
            second.await.unwrap(),
            Err(KeepError::PermissionDenied(_))
        ));
        assert_eq!(cb.prompts.load(SeqCst), 1, "the waiter was asked");
    }

    // A connect that waited and then met the kill switch is told rejected,
    // like any refused connect, rather than learning the switch is on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_waiting_connect_meeting_the_kill_switch_is_told_rejected() {
        use std::sync::atomic::Ordering::SeqCst;
        let (handler, cb, release, apps, signer_pk) = held_handler(1).await;

        let first = spawn_sign(&handler, apps[0], signer_pk);
        until(|| cb.prompts.load(SeqCst) == 1).await;
        let stranger = Keys::generate().public_key();
        let connect = {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move { handler.handle_connect(stranger, None, None, None).await })
        };
        until(|| handler.prompt_waiters.load(SeqCst) == 1).await;
        handler.set_kill_switch(true);

        release.send(()).unwrap();
        assert!(matches!(first.await.unwrap(), Err(KeepError::UserRejected)));
        assert!(matches!(
            connect.await.unwrap(),
            Err(KeepError::UserRejected)
        ));
    }

    // A connect turned away as busy reads to the client like a refusal, so an
    // unapproved key learns nothing about other prompts, and it is not
    // remembered or audited as the owner's answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_busy_connect_is_told_rejected() {
        use std::sync::atomic::Ordering::SeqCst;
        let (handler, cb, release, apps, signer_pk) = held_handler(MAX_PROMPT_WAITERS + 1).await;

        let mut tasks = vec![spawn_sign(&handler, apps[0], signer_pk)];
        until(|| cb.prompts.load(SeqCst) == 1).await;
        for app in &apps[1..=MAX_PROMPT_WAITERS] {
            tasks.push(spawn_sign(&handler, *app, signer_pk));
        }
        until(|| handler.prompt_waiters.load(SeqCst) == MAX_PROMPT_WAITERS).await;

        let stranger = Keys::generate().public_key();
        assert!(matches!(
            handler.handle_connect(stranger, None, None, None).await,
            Err(KeepError::UserRejected)
        ));
        assert_eq!(cb.prompts.load(SeqCst), 1, "the stranger was asked");
        let stranger_hex = stranger.to_hex();
        assert!(!handler
            .audit
            .lock()
            .await
            .by_app(&stranger_hex)
            .any(|e| matches!(e.action, AuditAction::UserRejected)));

        for _ in 0..tasks.len() {
            release.send(()).unwrap();
        }
        for task in tasks {
            assert!(matches!(task.await.unwrap(), Err(KeepError::UserRejected)));
        }
    }

    /// The wiring, end to end through the handler rather than the permission
    /// map. A refusal carrying a duration must stop the next request without
    /// prompting a second time.
    #[tokio::test]
    async fn a_remembered_rejection_refuses_the_next_request_without_prompting() {
        let (handler, cb, app, signer_pk) = rejecting_handler(RememberDuration::OneHour).await;

        for body in ["one", "two", "three"] {
            let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], body);
            assert!(handler.handle_sign_event(app, ev).await.is_err());
        }

        assert_eq!(
            cb.sign_event_prompts
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the user should be asked once; the refusal answers the retries"
        );
    }

    /// The negative that matters most. A one-shot refusal must leave nothing
    /// behind: if it recorded a window, every "no, this once" would become a
    /// lasting silent block the user never asked for.
    #[tokio::test]
    async fn a_one_shot_rejection_records_nothing() {
        let (handler, cb, app, signer_pk) = rejecting_handler(RememberDuration::JustThisTime).await;

        for body in ["one", "two", "three"] {
            let ev = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], body);
            assert!(handler.handle_sign_event(app, ev).await.is_err());
        }

        assert_eq!(
            cb.sign_event_prompts
                .load(std::sync::atomic::Ordering::SeqCst),
            3,
            "a one-shot refusal must not silently persist; every request should still ask"
        );
    }

    /// A remembered refusal is scoped to the kind it was given for.
    #[tokio::test]
    async fn a_remembered_rejection_does_not_cover_other_kinds() {
        let (handler, cb, app, signer_pk) = rejecting_handler(RememberDuration::OneHour).await;

        let first = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "a");
        assert!(handler.handle_sign_event(app, first).await.is_err());

        let other = UnsignedEvent::new(
            signer_pk,
            Timestamp::now(),
            Kind::from(30023u16),
            vec![],
            "b",
        );
        assert!(handler.handle_sign_event(app, other).await.is_err());

        assert_eq!(
            cb.sign_event_prompts
                .load(std::sync::atomic::Ordering::SeqCst),
            2,
            "refusing one kind must not silently refuse a different one"
        );
    }

    #[tokio::test]
    async fn remembered_grant_skips_next_same_kind_prompt() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RememberingCallbacks {
            remember: RememberDuration::Forever,
            sign_event_prompts: std::sync::atomic::AtomicUsize::new(0),
        });
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb.clone()))
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();

        let first = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "one");
        handler.handle_sign_event(app, first).await.unwrap();

        let second = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "two");
        handler.handle_sign_event(app, second).await.unwrap();

        assert_eq!(
            cb.sign_event_prompts
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a Forever grant must skip the prompt on the next same-kind request"
        );
    }

    #[tokio::test]
    async fn nip98_forever_is_clamped_to_timed_remember() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RememberingCallbacks {
            remember: RememberDuration::Forever,
            sign_event_prompts: std::sync::atomic::AtomicUsize::new(0),
        });
        let handler =
            SignerHandler::new(keyring, Arc::clone(&permissions), audit, Some(cb.clone()))
                .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();

        let tags = vec![
            Tag::parse(["u", "https://a.example/api"]).unwrap(),
            Tag::parse(["method", "GET"]).unwrap(),
        ];
        let first = UnsignedEvent::new(
            signer_pk,
            Timestamp::now(),
            NIP98_HTTP_AUTH,
            tags.clone(),
            "",
        );
        handler.handle_sign_event(app, first).await.unwrap();

        let second = UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, tags, "");
        handler.handle_sign_event(app, second).await.unwrap();

        assert_eq!(
            cb.sign_event_prompts
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "NIP-98 Forever is clamped to a timed remember, so the second request must skip the prompt"
        );
        let pm = permissions.lock().await;
        let granted = pm.get_app(&app).unwrap();
        assert!(
            !granted.auto_approve_kinds.contains(&NIP98_HTTP_AUTH),
            "NIP-98 must never be granted forever (auto-approve kind)"
        );
        assert!(
            granted.has_unexpired_timed_grant(NIP98_HTTP_AUTH),
            "NIP-98 Forever must be persisted as a short timed grant"
        );
    }

    #[tokio::test]
    async fn nip98_opt_in_short_remember_skips_next_prompt() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(RememberingCallbacks {
            remember: RememberDuration::OneMinute,
            sign_event_prompts: std::sync::atomic::AtomicUsize::new(0),
        });
        let handler =
            SignerHandler::new(keyring, Arc::clone(&permissions), audit, Some(cb.clone()))
                .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();

        let tags = vec![
            Tag::parse(["u", "https://a.example/api"]).unwrap(),
            Tag::parse(["method", "GET"]).unwrap(),
        ];
        let first = UnsignedEvent::new(
            signer_pk,
            Timestamp::now(),
            NIP98_HTTP_AUTH,
            tags.clone(),
            "",
        );
        handler.handle_sign_event(app, first).await.unwrap();

        // Second request uses a DIFFERENT url/method: the grant is scoped to
        // (app, kind) only, so within the window it covers any url/method. This
        // documents the time-only scope boundary (#613) rather than implying
        // per-url scoping.
        let other_tags = vec![
            Tag::parse(["u", "https://b.example/other"]).unwrap(),
            Tag::parse(["method", "POST"]).unwrap(),
        ];
        let second =
            UnsignedEvent::new(signer_pk, Timestamp::now(), NIP98_HTTP_AUTH, other_tags, "");
        handler.handle_sign_event(app, second).await.unwrap();

        assert_eq!(
            cb.sign_event_prompts
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an opt-in OneMinute remember skips the prompt on the next NIP-98 request, \
             even for a different url/method within the clamped window"
        );
        let pm = permissions.lock().await;
        let granted = pm.get_app(&app).unwrap();
        assert!(granted.has_unexpired_timed_grant(NIP98_HTTP_AUTH));
        assert!(!granted.auto_approve_kinds.contains(&NIP98_HTTP_AUTH));
    }

    #[test]
    fn clamp_nip98_remember_never_exceeds_max() {
        use RememberDuration::*;
        // Lock the over-limit fallback to the constant: the clamp returns
        // `TenMinutes` for anything past the cap, which is only safe while
        // `TenMinutes` equals `NIP98_MAX_REMEMBER_SECS`. Catches drift if either
        // the constant or the variant's seconds change independently.
        assert_eq!(TenMinutes.as_seconds(), Some(NIP98_MAX_REMEMBER_SECS));
        assert_eq!(clamp_nip98_remember(JustThisTime), JustThisTime);
        assert_eq!(clamp_nip98_remember(OneMinute), OneMinute);
        assert_eq!(clamp_nip98_remember(FiveMinutes), FiveMinutes);
        assert_eq!(clamp_nip98_remember(TenMinutes), TenMinutes);
        assert_eq!(clamp_nip98_remember(OneHour), TenMinutes);
        assert_eq!(clamp_nip98_remember(OneDay), TenMinutes);
        assert_eq!(clamp_nip98_remember(Forever), TenMinutes);
        for variant in [
            JustThisTime,
            OneMinute,
            FiveMinutes,
            TenMinutes,
            OneHour,
            OneDay,
            Forever,
        ] {
            if let Some(secs) = clamp_nip98_remember(variant).as_seconds() {
                assert!(
                    secs <= NIP98_MAX_REMEMBER_SECS,
                    "{variant:?} clamped above the NIP-98 max"
                );
            }
        }
    }

    /// Captures every `persist_permissions` snapshot so a test can assert the
    /// durable store mirrors the engine after a remember-grant and after a revoke.
    struct PersistCapturingCallbacks {
        snapshots: std::sync::Mutex<Vec<Vec<keep_core::relay::StoredBunkerPermission>>>,
    }
    impl crate::types::ServerCallbacks for PersistCapturingCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult {
                approved: true,
                remember: RememberDuration::Forever,
            }
        }
        fn on_connect(&self, _pubkey: &str, _name: &str, _authorization: ConnectAuthorization) {}
        fn persist_permissions(
            &self,
            grants: Vec<keep_core::relay::StoredBunkerPermission>,
        ) -> bool {
            self.snapshots.lock().unwrap().push(grants);
            true
        }
    }

    #[tokio::test]
    async fn remember_grant_and_revoke_persist_engine_snapshot() {
        let keyring = setup_keyring();
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let audit = Arc::new(Mutex::new(AuditLog::new(100)));
        let cb = Arc::new(PersistCapturingCallbacks {
            snapshots: std::sync::Mutex::new(Vec::new()),
        });
        let handler = SignerHandler::new(keyring, permissions, audit, Some(cb.clone()))
            .with_connect_grant(Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT);

        let app = Keys::generate().public_key();
        handler.handle_connect(app, None, None, None).await.unwrap();
        let signer_pk = handler.our_pubkey().await.unwrap();

        // A remembered (Forever) sign grant must fire persist with the granted
        // kind captured in the durable snapshot.
        let unsigned = UnsignedEvent::new(signer_pk, Timestamp::now(), Kind::TextNote, vec![], "x");
        handler.handle_sign_event(app, unsigned).await.unwrap();

        let app_hex = app.to_hex();
        let after_grant = cb
            .snapshots
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("a remember-grant must persist a snapshot");
        let row = after_grant
            .iter()
            .find(|p| p.pubkey_hex == app_hex)
            .expect("granted app must be in the persisted snapshot");
        assert!(
            row.auto_approve_kinds.contains(&Kind::TextNote.as_u16()),
            "remembered kind must be captured in the persisted snapshot"
        );

        // Revoking the client must fire persist with the app absent.
        handler.revoke_client(&app).await;
        let after_revoke = cb
            .snapshots
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("revoke must persist a snapshot");
        assert!(
            !after_revoke.iter().any(|p| p.pubkey_hex == app_hex),
            "revoked app must be removed from the persisted snapshot"
        );
    }

    struct ListingCallbacks {
        listing: std::sync::Mutex<ClientListing>,
        snapshots: std::sync::Mutex<Vec<Vec<keep_core::relay::StoredBunkerPermission>>>,
        prompts: std::sync::atomic::AtomicUsize,
    }
    impl crate::types::ServerCallbacks for ListingCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            self.prompts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ApprovalResult::approved_once()
        }
        fn client_listing(&self) -> ClientListing {
            self.listing.lock().unwrap().clone()
        }
        fn persist_permissions(
            &self,
            grants: Vec<keep_core::relay::StoredBunkerPermission>,
        ) -> bool {
            self.snapshots.lock().unwrap().push(grants);
            true
        }
        fn persist_connect_secret(&self, _used: &str, _fresh: &str) -> bool {
            true
        }
    }

    /// A handler whose one connect secret admits every app, so admission
    /// is tested on its own.
    fn listing_handler(listing: ClientListing) -> (SignerHandler, Arc<ListingCallbacks>) {
        let (handler, cb) = prompting_handler(listing);
        let handler = handler
            .with_expected_secret("secret".into())
            .with_reusable_secret(true);
        (handler, cb)
    }

    /// A handler that asks the owner to approve each connect, and the owner
    /// approves.
    fn prompting_handler(listing: ClientListing) -> (SignerHandler, Arc<ListingCallbacks>) {
        let cb = Arc::new(ListingCallbacks {
            listing: std::sync::Mutex::new(listing),
            snapshots: std::sync::Mutex::new(Vec::new()),
            prompts: std::sync::atomic::AtomicUsize::new(0),
        });
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(cb.clone()),
        );
        (handler, cb)
    }

    fn prompts(cb: &ListingCallbacks) -> usize {
        cb.prompts.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn ask(handler: &SignerHandler, app: PublicKey) -> Result<ConnectAuthorization> {
        handler.handle_connect(app, None, None, None).await
    }

    // The owner is never asked to approve a connect that admission would then
    // refuse: at the listed cap, with the list unreadable, or with the table
    // full.
    #[tokio::test]
    async fn a_connect_admission_would_refuse_is_refused_before_the_prompt() {
        let listed: HashSet<PublicKey> = (0..PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| Keys::generate().public_key())
            .collect();
        let (handler, cb) = prompting_handler(ClientListing::Listed(listed.clone()));
        let stranger = Keys::generate().public_key();
        assert!(matches!(
            ask(&handler, stranger).await,
            Err(KeepError::UserRejected)
        ));
        assert_eq!(prompts(&cb), 0);
        assert!(handler
            .permissions
            .lock()
            .await
            .get_app(&stranger)
            .is_none());
        assert_eq!(
            last_reason(&handler).await.as_deref(),
            Some("not admitted before asking: too many connected apps")
        );

        *cb.listing.lock().unwrap() = ClientListing::Unavailable;
        assert!(matches!(
            ask(&handler, stranger).await,
            Err(KeepError::UserRejected)
        ));
        assert_eq!(prompts(&cb), 0);
        assert_eq!(
            last_reason(&handler).await.as_deref(),
            Some("not admitted before asking: app list unreadable")
        );

        let (handler, cb) = prompting_handler(ClientListing::Unrestricted);
        for _ in 0..PermissionManager::MAX_CONNECTED_APPS {
            ask(&handler, Keys::generate().public_key()).await.unwrap();
        }
        let before = prompts(&cb);
        assert!(matches!(
            ask(&handler, stranger).await,
            Err(KeepError::UserRejected)
        ));
        assert_eq!(prompts(&cb), before);
    }

    // A refused connect or cipher request is audited as a failure naming the
    // app and what it asked for.
    #[tokio::test]
    async fn a_refused_request_is_audited_as_a_failure() {
        // With no callbacks and no auto-approve, every prompt is refused.
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            None,
        );
        let app = Keys::generate().public_key();
        for method in ["connect", "nip44_encrypt"] {
            let refused = if method == "connect" {
                ask(&handler, app).await.map(drop)
            } else {
                handler
                    .require_approval(app, method, Permission::NIP44_ENCRYPT)
                    .await
                    .map(drop)
            };
            assert!(matches!(refused, Err(KeepError::UserRejected)), "{method}");
            let audit = handler.audit.lock().await;
            let entry = audit.recent(1).next().expect("the refusal is audited");
            assert!(matches!(entry.action, AuditAction::UserRejected));
            assert_eq!(entry.app_pubkey, app.to_hex());
            assert_eq!(entry.reason.as_deref(), Some(method));
            assert!(!entry.success, "{method}");
        }
    }

    async fn last_reason(handler: &SignerHandler) -> Option<String> {
        handler
            .audit
            .lock()
            .await
            .recent(1)
            .next()
            .and_then(|e| e.reason.clone())
    }

    // A connect that finds the table full once past any prompt is refused and
    // audited like any other refusal.
    #[tokio::test]
    async fn a_connect_refused_for_room_at_admission_is_audited() {
        let (handler, _) = listing_handler(ClientListing::Unrestricted);
        for _ in 0..PermissionManager::MAX_CONNECTED_APPS {
            connect(&handler, Keys::generate().public_key(), "secret")
                .await
                .unwrap();
        }
        assert!(matches!(
            connect(&handler, Keys::generate().public_key(), "secret").await,
            Err(KeepError::CapacityExceeded(_))
        ));
        assert_eq!(last_reason(&handler).await.as_deref(), Some("not admitted"));
    }

    // A connect admission would take is asked once and admitted, including a
    // listed client that finds the table full of apps it displaces.
    #[tokio::test]
    async fn a_connect_admission_would_take_is_asked_and_admitted() {
        let (handler, cb) = prompting_handler(ClientListing::Unrestricted);
        let app = Keys::generate().public_key();
        assert_eq!(
            ask(&handler, app).await.unwrap(),
            ConnectAuthorization::UserApproved
        );
        assert_eq!(prompts(&cb), 1);

        for _ in 1..PermissionManager::MAX_CONNECTED_APPS {
            ask(&handler, Keys::generate().public_key()).await.unwrap();
        }
        let client = Keys::generate().public_key();
        *cb.listing.lock().unwrap() = ClientListing::Listed(HashSet::from([client]));
        let before = prompts(&cb);
        assert_eq!(
            ask(&handler, client).await.unwrap(),
            ConnectAuthorization::UserApproved
        );
        assert_eq!(prompts(&cb), before + 1);
        assert!(handler.permissions.lock().await.get_app(&client).is_some());
    }

    async fn connect(
        handler: &SignerHandler,
        app: PublicKey,
        secret: &str,
    ) -> Result<ConnectAuthorization> {
        handler
            .handle_connect(app, None, Some(secret.into()), None)
            .await
    }

    #[tokio::test]
    async fn connect_at_the_listed_cap_is_refused_before_any_grant() {
        let listed: HashSet<PublicKey> = (0..PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| Keys::generate().public_key())
            .collect();
        let (handler, _) = listing_handler(ClientListing::Listed(listed.clone()));

        let stranger = Keys::generate().public_key();
        assert!(matches!(
            connect(&handler, stranger, "secret").await,
            Err(KeepError::CapacityExceeded(_))
        ));
        assert!(handler
            .permissions
            .lock()
            .await
            .get_app(&stranger)
            .is_none());

        let client = *listed.iter().next().unwrap();
        assert_eq!(
            connect(&handler, client, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        assert!(handler.permissions.lock().await.get_app(&client).is_some());
    }

    #[tokio::test]
    async fn connect_with_a_wrong_secret_is_refused_as_before_at_the_cap() {
        let listed: HashSet<PublicKey> = (0..PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| Keys::generate().public_key())
            .collect();
        let (handler, _) = listing_handler(ClientListing::Listed(listed));
        assert!(matches!(
            connect(&handler, Keys::generate().public_key(), "wrong").await,
            Err(KeepError::PermissionDenied(msg)) if msg == "invalid secret"
        ));
    }

    #[tokio::test]
    async fn listed_client_displaces_an_unlisted_app_and_persists() {
        let client = Keys::generate().public_key();
        let (handler, cb) = listing_handler(ClientListing::Unrestricted);
        let unlisted: Vec<PublicKey> = (0..PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| Keys::generate().public_key())
            .collect();
        for app in &unlisted {
            connect(&handler, *app, "secret").await.unwrap();
            assert!(handler
                .permissions
                .lock()
                .await
                .grant_kind_forever(app, Kind::TextNote));
        }
        *cb.listing.lock().unwrap() = ClientListing::Listed(HashSet::from([client]));
        connect(&handler, client, "secret").await.unwrap();

        let pm = handler.permissions.lock().await;
        assert!(pm.get_app(&client).is_some());
        let displaced: Vec<&PublicKey> = unlisted
            .iter()
            .filter(|app| pm.get_app(app).is_none())
            .collect();
        assert_eq!(displaced.len(), 1);
        let snapshot = cb.snapshots.lock().unwrap().last().cloned().unwrap();
        assert_eq!(snapshot.len(), PermissionManager::MAX_CONNECTED_APPS - 1);
        assert!(!snapshot
            .iter()
            .any(|p| p.pubkey_hex == displaced[0].to_hex()));
    }

    #[tokio::test]
    async fn an_unlisted_app_already_connected_reconnects_past_the_cap() {
        let app = Keys::generate().public_key();
        let (handler, cb) = listing_handler(ClientListing::Unrestricted);
        connect(&handler, app, "secret").await.unwrap();
        let listed: HashSet<PublicKey> = (0..PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| Keys::generate().public_key())
            .collect();
        *cb.listing.lock().unwrap() = ClientListing::Listed(listed);
        connect(&handler, app, "secret").await.unwrap();
        assert!(matches!(
            connect(&handler, Keys::generate().public_key(), "secret").await,
            Err(KeepError::CapacityExceeded(_))
        ));
    }

    #[tokio::test]
    async fn connect_is_refused_when_the_list_cannot_be_read() {
        let (handler, _) = listing_handler(ClientListing::Unavailable);
        let app = Keys::generate().public_key();
        assert!(matches!(
            connect(&handler, app, "secret").await,
            Err(KeepError::PermissionDenied(_))
        ));
        assert!(handler.permissions.lock().await.get_app(&app).is_none());
    }

    #[tokio::test]
    async fn a_connect_on_the_single_use_secret_is_refused_when_the_list_cannot_be_read() {
        let (handler, _) = single_use_handler(ClientListing::Unavailable);
        let app = Keys::generate().public_key();
        assert!(matches!(
            connect(&handler, app, "secret").await,
            Err(KeepError::PermissionDenied(msg)) if msg == "the connected app list cannot be read"
        ));
        assert_eq!(handler.connect_secret().unwrap().as_str(), "secret");
        assert!(handler.permissions.lock().await.get_app(&app).is_none());
    }

    /// Keeps a new connect secret but saves no grant, and records the
    /// actions logged.
    struct SavesNoGrant(std::sync::Mutex<Vec<(String, String)>>);
    impl crate::types::ServerCallbacks for SavesNoGrant {
        fn on_log(&self, event: crate::types::LogEvent) {
            self.0.lock().unwrap().push((event.app, event.action));
        }
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult::rejected()
        }
        fn persist_permissions(
            &self,
            _grants: Vec<keep_core::relay::StoredBunkerPermission>,
        ) -> bool {
            false
        }
        fn persist_connect_secret(&self, _used: &str, _fresh: &str) -> bool {
            true
        }
    }

    // A connect on the secret whose grant cannot be saved still connects,
    // since the secret is spent, and is reported as a grant a restart will
    // not restore.
    #[tokio::test]
    async fn a_grant_paired_on_the_secret_that_cannot_be_saved_is_reported() {
        let cb = Arc::new(SavesNoGrant(std::sync::Mutex::new(Vec::new())));
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(cb.clone()),
        )
        .with_expected_secret("secret".into());
        let app = Keys::generate().public_key();
        assert_eq!(
            connect(&handler, app, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        assert!(handler.permissions.lock().await.is_live(&app));
        assert_eq!(
            *cb.0.lock().unwrap(),
            vec![(app.to_hex()[..8].to_string(), GRANT_NOT_SAVED.to_string())]
        );
        assert!(handler.audit.lock().await.recent(3).any(|e| e
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("could not be saved"))));
    }

    /// Saves only the paired client's grant, recording whom it was told of.
    struct SavesPaired {
        logs: std::sync::Mutex<Vec<String>>,
        paired: std::sync::Mutex<Vec<PublicKey>>,
    }
    impl crate::types::ServerCallbacks for SavesPaired {
        fn on_log(&self, event: crate::types::LogEvent) {
            self.logs.lock().unwrap().push(event.action);
        }
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult::rejected()
        }
        fn persist_permissions(
            &self,
            _grants: Vec<keep_core::relay::StoredBunkerPermission>,
        ) -> bool {
            false
        }
        fn persist_paired(
            &self,
            client: &PublicKey,
            grants: Vec<keep_core::relay::StoredBunkerPermission>,
        ) -> bool {
            self.paired.lock().unwrap().push(*client);
            grants.iter().any(|g| g.pubkey_hex == client.to_hex())
        }
        fn persist_connect_secret(&self, _used: &str, _fresh: &str) -> bool {
            true
        }
    }

    // A pairing on the secret is saved through `persist_paired`, told the
    // connecting client, and reported as not saved only on its answer.
    #[tokio::test]
    async fn a_pairing_is_saved_for_the_client_that_connected() {
        let cb = Arc::new(SavesPaired {
            logs: std::sync::Mutex::new(Vec::new()),
            paired: std::sync::Mutex::new(Vec::new()),
        });
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(cb.clone()),
        )
        .with_expected_secret("secret".into());
        let app = Keys::generate().public_key();
        connect(&handler, app, "secret").await.unwrap();
        assert_eq!(*cb.paired.lock().unwrap(), vec![app]);
        assert!(cb.logs.lock().unwrap().is_empty());
    }

    /// Keeps the default `persist_connect_secret`, which refuses.
    struct DefaultCallbacks;
    impl crate::types::ServerCallbacks for DefaultCallbacks {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult::rejected()
        }
    }

    // Whether a spent secret is renewed follows where it came from: one
    // generated for this run is renewed in memory whatever callbacks are
    // installed, and a configured one only when they persist it.
    #[tokio::test]
    async fn a_secret_is_renewed_by_where_it_came_from() {
        let new = || {
            SignerHandler::new(
                setup_keyring(),
                Arc::new(Mutex::new(PermissionManager::new())),
                Arc::new(Mutex::new(AuditLog::new(100))),
                Some(Arc::new(DefaultCallbacks)),
            )
        };
        let ephemeral = new().with_ephemeral_secret("generated".into());
        assert!(
            connect(&ephemeral, Keys::generate().public_key(), "generated")
                .await
                .is_ok()
        );
        assert_ne!(ephemeral.connect_secret().unwrap().as_str(), "generated");
        let configured = new().with_expected_secret("configured".into());
        assert!(
            connect(&configured, Keys::generate().public_key(), "configured")
                .await
                .is_err()
        );
        assert_eq!(configured.connect_secret().unwrap().as_str(), "configured");
    }

    // Renewals are announced in the order the secrets were spent, even when
    // the first announcement is slow.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn renewals_are_announced_in_the_order_spent() {
        let announced = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let first = std::sync::atomic::AtomicBool::new(true);
        let order = Arc::clone(&announced);
        let handler = Arc::new(
            SignerHandler::new(
                setup_keyring(),
                Arc::new(Mutex::new(PermissionManager::new())),
                Arc::new(Mutex::new(AuditLog::new(100))),
                None,
            )
            .with_ephemeral_secret("s0".into())
            .with_secret_renewed(move |fresh| {
                if first.swap(false, Ordering::AcqRel) {
                    let _ = entered_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                }
                order.lock().unwrap().push(fresh.to_owned());
            }),
        );
        let spender = Arc::clone(&handler);
        let first_connect =
            tokio::spawn(
                async move { connect(&spender, Keys::generate().public_key(), "s0").await },
            );
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        let s1 = handler.connect_secret().unwrap().to_string();
        let spender = Arc::clone(&handler);
        let second = s1.clone();
        let second_connect =
            tokio::spawn(
                async move { connect(&spender, Keys::generate().public_key(), &second).await },
            );
        tokio::time::sleep(Duration::from_millis(300)).await;
        release_tx.send(()).unwrap();
        first_connect.await.unwrap().unwrap();
        second_connect.await.unwrap().unwrap();
        let s2 = handler.connect_secret().unwrap().to_string();
        assert_eq!(*announced.lock().unwrap(), vec![s1, s2]);
    }

    // A connect waiting for a slow renewal announcement to finish holds
    // nothing another request needs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_renewal_announcement_blocks_no_other_request() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let first = std::sync::atomic::AtomicBool::new(true);
        let handler = Arc::new(
            SignerHandler::new(
                setup_keyring(),
                Arc::new(Mutex::new(PermissionManager::new())),
                Arc::new(Mutex::new(AuditLog::new(100))),
                None,
            )
            .with_ephemeral_secret("s0".into())
            .with_secret_renewed(move |_| {
                if first.swap(false, Ordering::AcqRel) {
                    let _ = entered_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                }
            }),
        );
        let spender = Arc::clone(&handler);
        let first_connect =
            tokio::spawn(
                async move { connect(&spender, Keys::generate().public_key(), "s0").await },
            );
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        let s1 = handler.connect_secret().unwrap().to_string();
        let spender = Arc::clone(&handler);
        let second_connect =
            tokio::spawn(
                async move { connect(&spender, Keys::generate().public_key(), &s1).await },
            );
        tokio::time::sleep(Duration::from_millis(300)).await;
        let listed = tokio::time::timeout(Duration::from_secs(2), handler.list_clients()).await;
        release_tx.send(()).unwrap();
        assert_eq!(listed.expect("blocked behind the announcement").len(), 1);
        first_connect.await.unwrap().unwrap();
        second_connect.await.unwrap().unwrap();
    }

    fn single_use_handler(listing: ClientListing) -> (SignerHandler, Arc<ListingCallbacks>) {
        let (handler, cb) = prompting_handler(listing);
        (handler.with_expected_secret("secret".into()), cb)
    }

    // NIP-46: once one app has used the connect secret, another presenting
    // it is refused like a wrong one, and the app that used it keeps working.
    #[tokio::test]
    async fn a_used_connect_secret_admits_no_second_app() {
        let (handler, cb) = single_use_handler(ClientListing::Unrestricted);
        let first = Keys::generate().public_key();
        assert_eq!(
            connect(&handler, first, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        let next = handler.connect_secret().unwrap();
        assert_ne!(next.as_str(), "secret");
        assert!(handler
            .audit
            .lock()
            .await
            .recent(2)
            .any(|e| e.reason.as_deref() == Some("connect secret used up and replaced")));

        let second = Keys::generate().public_key();
        assert!(matches!(
            connect(&handler, second, "secret").await,
            Err(KeepError::PermissionDenied(msg)) if msg == "invalid secret"
        ));
        assert!(handler.permissions.lock().await.get_app(&second).is_none());
        assert_eq!(prompts(&cb), 0);

        handler.handle_get_public_key(first).await.unwrap();
        assert_eq!(
            connect(&handler, first, "secret").await.unwrap(),
            ConnectAuthorization::Readmitted
        );
        assert_eq!(
            handler
                .handle_connect(first, None, None, None)
                .await
                .unwrap(),
            ConnectAuthorization::Readmitted
        );
        assert_eq!(handler.connect_secret().unwrap(), next);

        assert_eq!(
            connect(&handler, second, &next).await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        assert_ne!(handler.connect_secret().unwrap(), next);
    }

    // The grant a connect admitted on the secret is persisted paired, so an
    // engine restored from it, as after a restart, readmits that app without
    // the secret it used up, with the permissions it held. An app with no
    // grant, as one never paired or whose grant was not restored, cannot.
    #[tokio::test]
    async fn a_grant_paired_on_the_secret_is_restored_and_readmits_its_app() {
        let client = Keys::generate().public_key();
        let (handler, cb) = single_use_handler(ClientListing::Listed(HashSet::from([client])));
        let handler = handler.with_connect_grant(Permission::GET_PUBLIC_KEY);
        assert_eq!(
            connect(&handler, client, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        let stored = cb.snapshots.lock().unwrap().last().cloned().unwrap();
        assert_eq!(stored.len(), 1);
        assert!(stored[0].paired);

        let (restarted, _) = single_use_handler(ClientListing::Listed(HashSet::from([client])));
        {
            let mut pm = restarted.permissions.lock().await;
            let app = crate::server::PreGrantedApp::from_stored(&stored[0]).unwrap();
            assert!(pm.restore_persisted(
                app.pubkey,
                app.name,
                app.permissions,
                app.auto_approve_kinds,
                app.duration,
                app.connected_at,
                app.timed_kind_grants,
                app.explicitly_remembered,
                app.paired,
            ));
        }
        assert_eq!(
            connect(&restarted, client, "used").await.unwrap(),
            ConnectAuthorization::Readmitted
        );
        let pm = restarted.permissions.lock().await;
        assert!(pm.has_permission(&client, Permission::GET_PUBLIC_KEY));
        assert!(!pm.has_permission(&client, Permission::SIGN_EVENT));
        drop(pm);

        let (empty, _) = single_use_handler(ClientListing::Listed(HashSet::from([client])));
        assert!(matches!(
            connect(&empty, client, "used").await,
            Err(KeepError::PermissionDenied(msg)) if msg == "invalid secret"
        ));
        assert!(empty.permissions.lock().await.get_app(&client).is_none());
    }

    // Two connects that both matched the secret wait on the permissions lock;
    // only the first to take it is admitted on the secret.
    #[tokio::test]
    async fn racing_connects_on_one_secret_admit_one_app() {
        let (handler, _) = single_use_handler(ClientListing::Unrestricted);
        let handler = Arc::new(handler);
        let held = Arc::clone(&handler.permissions).lock_owned().await;
        let racers: Vec<_> = (0..2)
            .map(|_| {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    connect(&handler, Keys::generate().public_key(), "secret").await
                })
            })
            .collect();
        // On this single-threaded runtime both run until they wait on the lock.
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        let mut admitted = 0;
        for racer in racers {
            match racer.await.unwrap() {
                Ok(auth) => {
                    assert_eq!(auth, ConnectAuthorization::SecretMatched);
                    admitted += 1;
                }
                Err(KeepError::PermissionDenied(msg)) => assert_eq!(msg, "invalid secret"),
                Err(e) => panic!("unexpected refusal: {e}"),
            }
        }
        assert_eq!(admitted, 1);
        assert_eq!(handler.permissions.lock().await.list_apps().count(), 1);
    }

    /// Revokes `app` from the engine each time the client list is read, which
    /// a connect does just before it takes the permissions lock to admit.
    struct RevokesOnListing {
        permissions: Arc<Mutex<PermissionManager>>,
        app: PublicKey,
    }
    impl crate::types::ServerCallbacks for RevokesOnListing {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult::approved_once()
        }
        fn client_listing(&self) -> ClientListing {
            self.permissions.try_lock().unwrap().revoke(&self.app);
            ClientListing::Unrestricted
        }
    }

    // An app that held a grant when its connect began, and lost it to a revoke
    // before the connect was admitted, needs the secret again.
    #[tokio::test]
    async fn a_revoke_during_a_connect_requires_the_secret() {
        let permissions = Arc::new(Mutex::new(PermissionManager::new()));
        let app = Keys::generate().public_key();
        permissions.lock().await.connect(app, "App".into());
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::clone(&permissions),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(Arc::new(RevokesOnListing {
                permissions: Arc::clone(&permissions),
                app,
            })),
        )
        .with_expected_secret("secret".into());
        assert!(matches!(
            handler.handle_connect(app, None, None, None).await,
            Err(KeepError::PermissionDenied(msg)) if msg == "invalid secret"
        ));
        assert!(permissions.lock().await.get_app(&app).is_none());
    }

    // An app whose grant expired, connecting on the right secret, uses it up
    // and gets a grant it can use.
    #[tokio::test]
    async fn a_secret_matched_connect_refreshes_an_expired_grant() {
        let (handler, _) = single_use_handler(ClientListing::Unrestricted);
        let app = Keys::generate().public_key();
        {
            let mut pm = handler.permissions.lock().await;
            pm.connect(app, "App".into());
            pm.set_duration(&app, PermissionDuration::Seconds(0));
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(!handler.permissions.lock().await.is_live(&app));
        assert_eq!(
            connect(&handler, app, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        assert_ne!(handler.connect_secret().unwrap().as_str(), "secret");
        handler.handle_get_public_key(app).await.unwrap();
    }

    struct RefusesNewSecret;
    impl crate::types::ServerCallbacks for RefusesNewSecret {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult::approved_once()
        }
    }

    // An embedder that keeps no record of the new secret, as the default
    // callback does, refuses the connect: the secret is not used up and the
    // app is not admitted on it, so a restart cannot bring a used secret back.
    #[tokio::test]
    async fn a_connect_whose_new_secret_cannot_be_kept_is_refused() {
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(Arc::new(RefusesNewSecret)),
        )
        .with_expected_secret("secret".into());
        let app = Keys::generate().public_key();
        assert!(matches!(
            connect(&handler, app, "secret").await,
            Err(KeepError::PermissionDenied(_))
        ));
        assert!(handler.permissions.lock().await.get_app(&app).is_none());
        assert_eq!(handler.connect_secret().unwrap().as_str(), "secret");
    }

    #[tokio::test]
    async fn a_reusable_secret_admits_every_app() {
        let (handler, _) = listing_handler(ClientListing::Unrestricted);
        for _ in 0..2 {
            connect(&handler, Keys::generate().public_key(), "secret")
                .await
                .unwrap();
        }
        assert_eq!(handler.connect_secret().unwrap().as_str(), "secret");
    }

    // Readmission without the secret keeps the grant the app holds, even on
    // a handler that grants every method to a headless connect.
    #[tokio::test]
    async fn a_readmitted_app_keeps_the_grant_it_holds() {
        let client = Keys::generate().public_key();
        let (handler, _) = prompting_handler(ClientListing::Listed(HashSet::from([client])));
        let handler = handler
            .with_expected_secret("secret".into())
            .with_auto_approve(true);
        handler.permissions.lock().await.connect_with_permissions(
            client,
            "App".into(),
            Permission::GET_PUBLIC_KEY,
            HashSet::new(),
        );
        assert_eq!(
            connect(&handler, client, "used").await.unwrap(),
            ConnectAuthorization::Readmitted
        );
        let pm = handler.permissions.lock().await;
        assert!(pm.has_permission(&client, Permission::GET_PUBLIC_KEY));
        assert!(!pm.has_permission(&client, Permission::SIGN_EVENT));
    }

    // A client whose row expired, presenting the current secret, is admitted
    // afresh on it and gets a grant it can use.
    #[tokio::test]
    async fn a_listed_client_with_an_expired_grant_is_admitted_afresh_on_the_secret() {
        let client = Keys::generate().public_key();
        let (handler, _) = single_use_handler(ClientListing::Listed(HashSet::from([client])));
        {
            let mut pm = handler.permissions.lock().await;
            pm.connect(client, "App".into());
            pm.set_duration(&client, PermissionDuration::Seconds(0));
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(
            connect(&handler, client, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        assert_ne!(handler.connect_secret().unwrap().as_str(), "secret");
        handler.handle_get_public_key(client).await.unwrap();
    }

    // A client whose row expired is refused without the current secret,
    // rather than acked onto a row that denies its next request, and the row
    // is not refreshed.
    #[tokio::test]
    async fn a_listed_client_with_an_expired_grant_needs_the_secret() {
        let client = Keys::generate().public_key();
        let (handler, _) = single_use_handler(ClientListing::Listed(HashSet::from([client])));
        {
            let mut pm = handler.permissions.lock().await;
            pm.connect(client, "App".into());
            pm.set_duration(&client, PermissionDuration::Seconds(0));
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(connect(&handler, client, "stale").await.is_err());
        assert!(connect(&handler, client, "").await.is_err());
        assert_eq!(handler.connect_secret().unwrap().as_str(), "secret");
        assert!(!handler.permissions.lock().await.is_live(&client));
    }

    // An unlisted connect refused at a full table leaves a listed client
    // whose grant expired needing the secret.
    #[tokio::test]
    async fn an_unlisted_connect_at_the_cap_leaves_an_expired_client_needing_the_secret() {
        let client = Keys::generate().public_key();
        let (handler, _) = single_use_handler(ClientListing::Listed(HashSet::from([client])));
        {
            let mut pm = handler.permissions.lock().await;
            pm.connect(client, "App".into());
            pm.set_duration(&client, PermissionDuration::Seconds(0));
            for _ in 1..PermissionManager::MAX_CONNECTED_APPS {
                assert!(pm.connect(Keys::generate().public_key(), "Other".into()));
            }
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            connect(&handler, Keys::generate().public_key(), "secret").await,
            Err(KeepError::CapacityExceeded(_))
        ));
        assert!(connect(&handler, client, "stale").await.is_err());
        assert_eq!(
            connect(&handler, client, "secret").await.unwrap(),
            ConnectAuthorization::SecretMatched
        );
        assert!(handler.permissions.lock().await.is_live(&client));
    }

    // A connect on the secret that admission would not take is refused
    // before anything changes: the secret is kept, no expired row is
    // evicted, and nothing is persisted.
    #[tokio::test]
    async fn a_connect_on_the_secret_that_does_not_fit_changes_nothing() {
        let listed = Keys::generate().public_key();
        let (handler, cb) = single_use_handler(ClientListing::Listed(HashSet::from([listed])));
        let expired = Keys::generate().public_key();
        {
            let mut pm = handler.permissions.lock().await;
            pm.connect(expired, "Expired".into());
            pm.set_duration(&expired, PermissionDuration::Seconds(0));
            for _ in 1..PermissionManager::MAX_CONNECTED_APPS {
                assert!(pm.connect(Keys::generate().public_key(), "Other".into()));
            }
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(matches!(
            connect(&handler, Keys::generate().public_key(), "secret").await,
            Err(KeepError::CapacityExceeded(_))
        ));
        assert_eq!(handler.connect_secret().unwrap().as_str(), "secret");
        assert!(handler.permissions.lock().await.get_app(&expired).is_some());
        assert!(cb.snapshots.lock().unwrap().is_empty());
    }

    /// Lists only `listed`, records every persisted grant snapshot, and keeps
    /// no record of a new connect secret.
    struct ListsOneKeepsNoSecret {
        listed: PublicKey,
        persisted: std::sync::atomic::AtomicUsize,
    }
    impl crate::types::ServerCallbacks for ListsOneKeepsNoSecret {
        fn on_log(&self, _event: crate::types::LogEvent) {}
        fn request_approval(&self, _request: ApprovalRequest) -> ApprovalResult {
            ApprovalResult::rejected()
        }
        fn client_listing(&self) -> ClientListing {
            ClientListing::Listed(HashSet::from([self.listed]))
        }
        fn persist_permissions(
            &self,
            _grants: Vec<keep_core::relay::StoredBunkerPermission>,
        ) -> bool {
            self.persisted
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }
    }

    // A listed newcomer refused because its pairing cannot be committed
    // evicts nobody from a full table, is not admitted, and nothing is
    // persisted, spent or announced.
    #[tokio::test]
    async fn a_refused_secret_write_evicts_nobody() {
        let newcomer = Keys::generate().public_key();
        let cb = Arc::new(ListsOneKeepsNoSecret {
            listed: newcomer,
            persisted: std::sync::atomic::AtomicUsize::new(0),
        });
        let announced = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&announced);
        let handler = SignerHandler::new(
            setup_keyring(),
            Arc::new(Mutex::new(PermissionManager::new())),
            Arc::new(Mutex::new(AuditLog::new(100))),
            Some(cb.clone()),
        )
        .with_expected_secret("secret".into())
        .with_secret_renewed(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        let existing: Vec<PublicKey> = (0..PermissionManager::MAX_CONNECTED_APPS)
            .map(|_| Keys::generate().public_key())
            .collect();
        {
            let mut pm = handler.permissions.lock().await;
            for app in &existing {
                assert!(pm.connect(*app, "App".into()));
            }
        }
        assert!(matches!(
            connect(&handler, newcomer, "secret").await,
            Err(KeepError::PermissionDenied(msg)) if msg == "connect refused"
        ));
        let pm = handler.permissions.lock().await;
        assert!(existing.iter().all(|app| pm.get_app(app).is_some()));
        assert!(pm.get_app(&newcomer).is_none());
        assert_eq!(cb.persisted.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(announced.load(Ordering::SeqCst), 0);
        assert_eq!(handler.connect_secret().unwrap().as_str(), "secret");
    }
}
