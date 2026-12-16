// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
mod descriptor;
mod ecdh;
mod enroll;
mod learning;
mod oprf;
mod pin_report;
mod psbt;
mod signing;
mod transport;

pub use psbt::PsbtSessionSnapshot;
pub(crate) use signing::SIGNING_ROUND_TIMEOUT;
pub use signing::{APPROVAL_ROUND_HARD_CAP, MAX_FAILOVER_ATTEMPTS, MAX_SIGNING_REQUEST_DURATION};
pub(crate) use transport::{require_accepted, NostrTransport};
pub use transport::{CosignTransport, RelayHealth, RelayHealthStatus};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ::rand::seq::IndexedRandom;
use nostr_sdk::prelude::*;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc, Mutex as TokioMutex};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::dkg::default_relay_opts;
use keep_core::frost::SharePackage;
use keep_core::relay::{
    validate_relay_url, validate_relay_url_allow_internal, ALLOW_INTERNAL_HOSTS,
};

use crate::announce_attestor::AnnounceAttestor;
use crate::attestation::{
    derive_announce_attestation_nonce, verify_peer_attestation, ExpectedPcrs,
};
use crate::audit::SigningAuditLog;
use crate::descriptor_session::DescriptorSessionManager;
use crate::ecdh::EcdhSessionManager;
use crate::enroll_session::OprfEnrollSessionManager;
use crate::error::{FrostNetError, Result};
use crate::event::KfpEventBuilder;
use crate::nonce_pool::{NonceId, NoncePool};
use crate::nonce_store::{FileNonceStore, NonceStore};
use crate::oprf_session::{OprfEvalRateLimiter, OprfUnlockSessionManager};
use crate::peer::{AttestationStatus, Peer, PeerManager, PeerStatus};
use crate::pinned_transport::TlsPinning;
use crate::pinning::PinRejection;
use crate::protocol::*;
use crate::psbt_session::PsbtSessionManager;
use crate::session::{NetworkSession, SessionManager};
use crate::tpm_policy::{appraise_tpm_quote, TpmAttestationPolicy};

/// Error returned by [`PersistedDescriptorLookup::latest_version_for`] when
/// the underlying descriptor store cannot be queried (e.g. vault locked or
/// mutex poisoned). Callers must fail-closed rather than treating this as
/// "no descriptor known".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorLookupUnavailable;

impl std::fmt::Display for DescriptorLookupUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("persisted descriptor store unavailable")
    }
}

impl std::error::Error for DescriptorLookupUnavailable {}

/// Outcome of resolving the successor (NEW) descriptor for a session keyed on
/// an OLD descriptor hash. Used by responders to decide whether an automated
/// migration sweep destination must be re-derived and validated (#414).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuccessorLookup {
    /// The session descriptor is the current tip: no descriptor back-points to
    /// it, so there is nothing to validate and signing may proceed.
    Tip,
    /// Exactly one successor descriptor was resolved. Carries its external
    /// (receive) descriptor and canonical network string so the destination can
    /// be re-derived against the *successor's own* network.
    Found {
        external_descriptor: String,
        network: String,
    },
    /// The descriptor store could not be read (vault locked or poisoned).
    /// Callers must fail closed rather than skip the destination check.
    Unavailable,
    /// More than one descriptor back-points to the session hash. The lineage is
    /// ambiguous and a destination cannot be derived deterministically; callers
    /// must fail closed.
    Ambiguous,
}

/// Fallback lookup for finalized wallet descriptors that have been persisted
/// outside of the in-memory `DescriptorSessionManager` (e.g. stored by the
/// host application). Used when a PSBT coordination message arrives for a
/// descriptor whose session is no longer held in memory (e.g. after restart).
pub trait PersistedDescriptorLookup: Send + Sync {
    /// Returns `true` if a persisted descriptor for `group` exists with the
    /// canonical hash equal to `hash`. Implementations must use the same
    /// length-framed digest produced by `WalletDescriptor::canonical_hash`,
    /// i.e. `sha256(le_u64(len(external)) || external || le_u64(len(internal))
    /// || internal || policy_hash)`, so the framed digests match across
    /// stores.
    fn find_by_hash(&self, group: &[u8; 32], hash: &[u8; 32]) -> bool;

    /// Return the canonical network string of the persisted descriptor whose
    /// group + canonical hash match, if any. Used by snapshot helpers to
    /// report the network without having to infer it from output scripts
    /// (which mis-classifies regtest/testnet equivalences).
    fn network_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> Option<String> {
        let _ = (group, hash);
        None
    }

    /// Return the external (receive) descriptor string of the persisted
    /// descriptor whose group + canonical hash match, if any. Used by the
    /// migration sweep to bind a supplied recovery output to the persisted OLD
    /// descriptor, so the source of truth survives session reaping/restart.
    fn external_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> Option<String> {
        let _ = (group, hash);
        None
    }

    /// Return the `policy_hash` of the persisted descriptor whose group +
    /// canonical hash match, if any. Used at both PSBT trust boundaries (the
    /// proposer's `request_psbt_spend` and the responder's descriptor_hash
    /// verification) to refuse a spend bound to a placeholder (all-zero)
    /// policy_hash, matching the CLI spend guard. A descriptor imported before
    /// its policy is coordinated carries `policy_hash == [0; 32]`, yet its
    /// canonical hash is non-zero, so the plain all-zero-hash check cannot catch
    /// it. `None` (no match, no lookup configured, or the vault temporarily
    /// unreadable) means "cannot confirm" and is not a rejection: the per-caller
    /// CLI/desktop spend paths keep their own fail-closed guard on the loaded
    /// descriptor. This projection is defense-in-depth.
    fn policy_hash_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> Option<[u8; 32]> {
        let _ = (group, hash);
        None
    }

    /// Return the largest persisted descriptor version for the given group,
    /// `Ok(None)` if no descriptor exists, or `Err(DescriptorLookupUnavailable)`
    /// if the underlying store could not be queried (e.g. vault locked). Used
    /// to validate that an inbound `DescriptorMigrate` strictly increases the
    /// version. No default impl is provided: silently returning `Ok(None)`
    /// would disable the monotonic version check, allowing downgrade replay
    /// of `DescriptorMigrate`. Callers must fail-closed on `Err(_)` rather
    /// than treating it as "no descriptor known".
    fn latest_version_for(
        &self,
        group: &[u8; 32],
    ) -> std::result::Result<Option<u32>, DescriptorLookupUnavailable>;

    /// Resolve the successor (NEW) descriptor for `group` whose
    /// `previous_descriptor_hash` equals `hash`.
    ///
    /// Used by responders to validate that a PSBT signature request keyed on an
    /// OLD descriptor (i.e. an automated migration sweep) actually pays a
    /// NEW-descriptor-controlled address. Without this check, an authorized
    /// proposer can drive any destination through `request_psbt_spend` (see
    /// #414) because the proposer-side re-derivation in
    /// `request_descriptor_migration_sweep` is not a security boundary.
    ///
    /// Implementations must fail closed: return [`SuccessorLookup::Unavailable`]
    /// when the store cannot be read and [`SuccessorLookup::Ambiguous`] when
    /// more than one descriptor back-points to `hash`. The default impl reports
    /// `Unavailable` so an unconfigured lookup never silently skips the check.
    fn successor_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> SuccessorLookup {
        let _ = (group, hash);
        SuccessorLookup::Unavailable
    }

    /// Every stored descriptor version of `group`, which the node resolves the
    /// wallet chains a sign request may name from. Fails closed with
    /// `Err(DescriptorLookupUnavailable)` when the store cannot be read. The
    /// default reports none stored, so only the legacy chain and the share's
    /// own chaincode are known.
    fn wallet_descriptors_for(
        &self,
        group: &[u8; 32],
    ) -> std::result::Result<Vec<keep_core::wallet::WalletDescriptor>, DescriptorLookupUnavailable>
    {
        let _ = group;
        Ok(Vec::new())
    }
}

/// Where a node reads `group`'s stored wallet descriptor versions from, to
/// resolve the wallet chains a sign request may name. Fails closed with
/// `Err(DescriptorLookupUnavailable)` when the store cannot be read.
pub type WalletDescriptorSource = Arc<
    dyn Fn(
            &[u8; 32],
        ) -> std::result::Result<
            Vec<keep_core::wallet::WalletDescriptor>,
            DescriptorLookupUnavailable,
        > + Send
        + Sync,
>;

/// Shared `PersistedDescriptorLookup` adapter over a `Keep` accessor closure.
///
/// The closure is invoked on every query and is expected to return the
/// currently-persisted descriptors, or `None` if the vault cannot be read
/// (e.g. locked or mutex poisoned). When the closure returns `None` the
/// lookup logs a warning and reports no match (fail-closed); callers must
/// ensure the vault is unlocked for PSBT coordination to succeed.
pub struct KeepDescriptorLookup<F>
where
    F: Fn() -> Option<Vec<keep_core::wallet::WalletDescriptor>> + Send + Sync + 'static,
{
    fetch: F,
}

impl<F> KeepDescriptorLookup<F>
where
    F: Fn() -> Option<Vec<keep_core::wallet::WalletDescriptor>> + Send + Sync + 'static,
{
    pub fn new(fetch: F) -> Self {
        Self { fetch }
    }

    fn lookup<T>(
        &self,
        f: impl FnOnce(&keep_core::wallet::WalletDescriptor) -> Option<T>,
        group: &[u8; 32],
        hash: &[u8; 32],
    ) -> Option<T> {
        let Some(descriptors) = (self.fetch)() else {
            tracing::warn!(
                group = %hex::encode(group),
                descriptor_hash = %hex::encode(hash),
                "KeepDescriptorLookup could not read persisted descriptors (vault locked or unavailable); treating as no-match",
            );
            return None;
        };
        descriptors
            .iter()
            .find(|d| &d.group_pubkey == group && &d.canonical_hash() == hash)
            .and_then(f)
    }
}

impl<F> PersistedDescriptorLookup for KeepDescriptorLookup<F>
where
    F: Fn() -> Option<Vec<keep_core::wallet::WalletDescriptor>> + Send + Sync + 'static,
{
    fn find_by_hash(&self, group: &[u8; 32], hash: &[u8; 32]) -> bool {
        self.lookup(|_| Some(()), group, hash).is_some()
    }

    fn network_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> Option<String> {
        self.lookup(|d| Some(d.network.clone()), group, hash)
    }

    fn external_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> Option<String> {
        self.lookup(|d| Some(d.external_descriptor.clone()), group, hash)
    }

    fn policy_hash_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> Option<[u8; 32]> {
        self.lookup(|d| Some(d.policy_hash), group, hash)
    }

    fn latest_version_for(
        &self,
        group: &[u8; 32],
    ) -> std::result::Result<Option<u32>, DescriptorLookupUnavailable> {
        let Some(descriptors) = (self.fetch)() else {
            tracing::warn!(
                group = %hex::encode(group),
                "KeepDescriptorLookup could not read persisted descriptors for latest_version_for (vault locked or unavailable); failing closed",
            );
            return Err(DescriptorLookupUnavailable);
        };
        Ok(descriptors
            .iter()
            .filter(|d| &d.group_pubkey == group)
            .map(|d| d.version)
            .max())
    }

    fn successor_for(&self, group: &[u8; 32], hash: &[u8; 32]) -> SuccessorLookup {
        let Some(descriptors) = (self.fetch)() else {
            tracing::warn!(
                group = %hex::encode(group),
                descriptor_hash = %hex::encode(hash),
                "KeepDescriptorLookup could not read persisted descriptors for successor_for (vault locked or unavailable); failing closed",
            );
            return SuccessorLookup::Unavailable;
        };
        // Resolve the session descriptor's own version from the same snapshot so
        // the read is a single lock-scope (no TOCTOU vs. the caller's separate
        // OLD-descriptor fetch) and so an n+1 successor can be selected
        // deterministically.
        let session_version = descriptors
            .iter()
            .find(|d| &d.group_pubkey == group && &d.canonical_hash() == hash)
            .map(|d| d.version);
        let is_successor = |d: &&keep_core::wallet::WalletDescriptor| {
            &d.group_pubkey == group && d.previous_descriptor_hash.as_ref() == Some(hash)
        };
        let matches: Vec<&keep_core::wallet::WalletDescriptor> =
            descriptors.iter().filter(is_successor).collect();
        match matches.as_slice() {
            [] => SuccessorLookup::Tip,
            [only] => SuccessorLookup::Found {
                external_descriptor: only.external_descriptor.clone(),
                network: only.network.clone(),
            },
            _ => {
                // If multiple descriptors back-point to the same OLD hash, prefer
                // the one at version session+1; only fail closed when the lineage
                // is genuinely ambiguous (no single n+1 successor).
                let next_version = session_version.map(|v| v.saturating_add(1));
                let chosen: Vec<&keep_core::wallet::WalletDescriptor> = match next_version {
                    Some(nv) => matches
                        .iter()
                        .copied()
                        .filter(|d| d.version == nv)
                        .collect(),
                    None => Vec::new(),
                };
                if let [only] = chosen.as_slice() {
                    return SuccessorLookup::Found {
                        external_descriptor: only.external_descriptor.clone(),
                        network: only.network.clone(),
                    };
                }
                tracing::warn!(
                    group = %hex::encode(group),
                    descriptor_hash = %hex::encode(hash),
                    successor_count = matches.len(),
                    "multiple descriptors back-point to the session hash with no single version+1 successor; failing closed (ambiguous lineage)",
                );
                SuccessorLookup::Ambiguous
            }
        }
    }

    fn wallet_descriptors_for(
        &self,
        group: &[u8; 32],
    ) -> std::result::Result<Vec<keep_core::wallet::WalletDescriptor>, DescriptorLookupUnavailable>
    {
        let Some(descriptors) = (self.fetch)() else {
            tracing::warn!(
                group = %hex::encode(group),
                "KeepDescriptorLookup could not read persisted descriptors for wallet_descriptors_for (vault locked or unavailable); failing closed",
            );
            return Err(DescriptorLookupUnavailable);
        };
        Ok(descriptors
            .into_iter()
            .filter(|d| &d.group_pubkey == group)
            .collect())
    }
}

/// Send/receive policy for a peer, keyed by its share index so it keeps
/// applying when the peer's transport key changes (a refresh rotates it).
#[derive(Clone, Debug)]
pub struct PeerPolicy {
    pub share_index: u16,
    pub allow_send: bool,
    pub allow_receive: bool,
}

impl PeerPolicy {
    pub fn new(share_index: u16) -> Self {
        Self {
            share_index,
            allow_send: true,
            allow_receive: true,
        }
    }

    pub fn allow_send(mut self, allow: bool) -> Self {
        self.allow_send = allow;
        self
    }

    pub fn allow_receive(mut self, allow: bool) -> Self {
        self.allow_receive = allow;
        self
    }
}

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub session_id: [u8; 32],
    pub message: Vec<u8>,
    pub threshold: u16,
    pub participants: Vec<u16>,
    pub requester: u16,
    /// Requester-supplied label for the 32 bytes in `message`. Frost-secp256k1
    /// signs the bytes verbatim, so a "nostr-event" digest is byte-for-byte
    /// indistinguishable from a Bitcoin taproot key-path sighash. Hooks use
    /// this to gate (or refuse) requests whose label doesn't match the
    /// expected domain on this group. See [`RefuseRawSignatureHooks`].
    pub message_type: String,
    /// Optional structured payload the requester attached so the responder
    /// can recompute the digest from a typed body and reject cross-domain
    /// label spoofs (#529). Presence is required by
    /// [`RequireStructuredPayloadHooks`] for hybrid Nostr + Bitcoin groups;
    /// the recompute-and-compare is performed unconditionally when present.
    pub structured_payload: Option<Vec<u8>>,
    /// BIP-32 unhardened derivation path off the group pubkey (#487 PR3).
    /// Empty means the request signs under the group key; non-empty means
    /// the aggregate signature will verify under the derived child pubkey.
    /// Hooks can inspect this to gate signing under specific chains (e.g.
    /// enforce `/0/*` for receive and refuse `/1/*` on a receive-only role).
    pub derivation_path: Vec<u32>,
    /// Set on a key-path spend of a taproot output: the signature will verify
    /// under the output key, so it moves the group's funds. Co-signing one also
    /// needs [`SigningHooks::approve_key_path_spend`].
    pub taproot_tweak: Option<TaprootTweakPayload>,
    /// The [`crate::wallet_chain_id`] of the chaincode this node resolved
    /// `derivation_path` under, so a hook can tell one chain's `/0/3` from
    /// another's. `None` when the request has no path.
    pub wallet_chain: Option<[u8; 32]>,
}

impl From<&NetworkSession> for SessionInfo {
    fn from(session: &NetworkSession) -> Self {
        Self {
            session_id: *session.session_id(),
            message: session.message().to_vec(),
            threshold: session.threshold(),
            participants: session.participants().to_vec(),
            // NetworkSession does not retain the requester index, so this
            // post_sign-side conversion cannot populate it; message_type is
            // carried through so post_sign sees the original domain label.
            requester: 0,
            message_type: session.message_type().to_string(),
            // NetworkSession does not persist the structured payload (only the
            // digest is signed); post_sign observers see the domain label but
            // not the body. Fine for notification purposes; the recompute
            // check runs in pre_sign where the request is in scope.
            structured_payload: None,
            derivation_path: session.derivation_path().to_vec(),
            taproot_tweak: session.taproot_tweak(),
            wallet_chain: session.wallet_chaincode().map(crate::wallet_chain_id),
        }
    }
}

/// How [`SigningHooks::begin_approval`] answers a sign request.
pub enum Approval {
    /// Decided now: `Ok` co-signs, `Err` refuses.
    Decided(Result<()>),
    /// Waiting on a human. Resolves to the decision, which counts only if it
    /// arrives before the deadline the hook was given.
    Pending(std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>),
}

/// Hooks for observing and controlling the signing process.
///
/// Implementations should be non-blocking and return quickly to avoid
/// delaying the signing protocol. To prevent deadlocks, hook implementations
/// must not call `KfpNode::set_hooks` from within a hook.
pub trait SigningHooks: Send + Sync {
    /// Called before a node participates in a signing session.
    ///
    /// Returning an `Err` will abort the signing session.
    fn pre_sign(&self, session: &SessionInfo) -> Result<()>;

    /// Called after a signature has been successfully generated.
    ///
    /// This is for notification purposes and cannot fail. Long-running
    /// operations should be offloaded to a separate task.
    fn post_sign(&self, session: &SessionInfo, signature: &[u8; 64]);

    /// Called by an OPRF-unlock holder before it evaluates a requester's blinded
    /// element. Returning `false` declines the evaluation without producing a
    /// partial.
    ///
    /// SECURITY: the default is DENY. The OPRF input is a fixed, low-entropy
    /// label and the box already holds one share, so in a 2-of-3 a single
    /// auto-answered evaluation is enough to derive the volume key (the rate
    /// limit does not help: one eval suffices). A holder MUST therefore opt in
    /// explicitly by overriding this with a real policy (human approval on the
    /// phone, an out-of-band confirmation on the replica). Leaving the default
    /// keeps the oracle closed.
    ///
    /// Returns a boxed future rather than using `async fn` so the trait stays
    /// object-safe (`Arc<dyn SigningHooks>`), avoiding an `async-trait`
    /// dependency for one method.
    fn approve_oprf_eval(
        &self,
        requester_share_index: u16,
        session_id: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        let _ = (requester_share_index, session_id);
        Box::pin(async { false })
    }

    /// Called before a node co-signs a key-path spend of one of the group's
    /// taproot outputs (a request with [`SessionInfo::taproot_tweak`]), after it
    /// has checked the input is the group's own output and before
    /// [`Self::pre_sign`]. Returning `false` refuses.
    ///
    /// SECURITY: the default is DENY. Such a signature spends real funds, and
    /// the node's own checks only prove whose output it is, not where the money
    /// goes. A co-signer opts in only where something decides that: a human who
    /// is shown the spend, or a destination and amount policy.
    ///
    /// When [`Self::begin_approval`] returns [`Approval::Pending`], this is
    /// called again on the hooks in place once the human approves, so it must
    /// be idempotent and must not prompt.
    fn approve_key_path_spend(&self, session: &SessionInfo) -> bool {
        let _ = session;
        false
    }

    /// Called on a co-signer after [`Self::pre_sign`] allowed a sign request.
    /// Return [`Approval::Pending`] when the decision waits on a human: the
    /// node keeps answering other messages, tells a requester announcing
    /// [`crate::CAPABILITY_APPROVAL_PENDING`] to hold the round open, and
    /// refuses if the future has not resolved by `deadline`. The default
    /// approves at once, leaving the whole decision to `pre_sign`.
    ///
    /// A hook that overrides this must keep `pre_sign` non-interactive: the
    /// node calls it first for every request, and again once a pending
    /// approval resolves in favor, before anything is committed, so it is
    /// where the policy and the kill switch belong. The returned future must
    /// not show anything until it is first polled: the node can still refuse
    /// the request after this returns and drop the future unpolled.
    fn begin_approval(&self, session: &SessionInfo, deadline: std::time::Instant) -> Approval {
        let _ = (session, deadline);
        Approval::Decided(Ok(()))
    }

    /// Called before a node answers a peer's ECDH request with its partial,
    /// with the peer, and before it starts its own, with its own key.
    /// Returning an `Err` refuses. A quorum of partials combines to the group's
    /// ECDH secret with a recipient the requester picks, which decrypts the
    /// group's NIP-04 and NIP-44 messages, so a hook with a kill switch must
    /// refuse here as it does in [`Self::pre_sign`]. The default answers, as
    /// nodes did before this hook existed.
    fn approve_ecdh(&self, requester: &PublicKey) -> Result<()> {
        let _ = requester;
        Ok(())
    }
}

pub struct NoOpHooks;

impl SigningHooks for NoOpHooks {
    fn pre_sign(&self, _session: &SessionInfo) -> Result<()> {
        Ok(())
    }
    fn post_sign(&self, _session: &SessionInfo, _signature: &[u8; 64]) {}
}

/// Pre-sign policy that refuses requests whose `message_type` label is `"raw"`
/// (compared case- and whitespace-insensitively).
///
/// The honest signing paths that produce unstructured 32-byte digests, the
/// built-in `frost-network sign` command and the hardware bridge, label them
/// `"raw"`. A signature over such a digest is byte-for-byte indistinguishable
/// from a Bitcoin taproot key-path sighash for the same group key, so on a
/// group that also coordinates a Bitcoin wallet descriptor a `"raw"` request
/// can be confused with (or substituted for) a spend authorization. Operators
/// of hybrid Nostr + Bitcoin groups install this hook so those raw requests
/// are rejected and only structured, domain-labeled requests proceed.
///
/// This is a denylist, not an allowlist: it stops the honest raw-signing
/// paths, but it does NOT stop an adversary. Because `message_type` is
/// requester-supplied and not bound to the signed bytes, a caller can relabel
/// a sighash as `"nostr-event"` (or anything else) and bypass the gate. The
/// real fix, binding the domain into the signed digest on the responder side,
/// is tracked under #524; until then, refusing `"raw"` outright is the
/// cheapest correctness-preserving gate against accidental misuse.
pub struct RefuseRawSignatureHooks;

impl SigningHooks for RefuseRawSignatureHooks {
    fn pre_sign(&self, session: &SessionInfo) -> Result<()> {
        if session
            .message_type
            .trim()
            .eq_ignore_ascii_case(crate::MSG_TYPE_RAW)
        {
            return Err(FrostNetError::PolicyViolation(format!(
                "co-signer refuses message_type=\"raw\" (group coordinates structured signatures only; see #524). \
                 session_id={}, requester=share {}",
                hex::encode(session.session_id),
                session.requester
            )));
        }
        Ok(())
    }
    fn post_sign(&self, _session: &SessionInfo, _signature: &[u8; 64]) {}
}

/// Pre-sign policy that refuses any request without a structured payload
/// (#529). Complement to [`RefuseRawSignatureHooks`]: raw is refused by
/// label, everything else must attach a typed body the responder recomputes
/// against. Combining the two closes the label-spoof hole for hybrid groups
/// that coordinate both Nostr events and Bitcoin taproot key-spend sighashes:
/// a caller can no longer relabel a Bitcoin sighash as `"nostr-event"` to
/// bypass the raw denylist, because the responder rejects a nostr-event that
/// carries no structured payload before the signing round begins, and
/// rejects one whose recomputed digest does not match `message`.
///
/// Default is OFF: existing groups keep working after a partial upgrade.
/// Operators flip this on per-group once all participants understand
/// structured payloads (see the migration story in #529).
pub struct RequireStructuredPayloadHooks;

impl SigningHooks for RequireStructuredPayloadHooks {
    fn pre_sign(&self, session: &SessionInfo) -> Result<()> {
        if session.structured_payload.is_none() {
            return Err(FrostNetError::PolicyViolation(format!(
                "co-signer requires a structured payload for every sign request (#529). \
                 session_id={}, requester=share {}, message_type={:?}",
                hex::encode(session.session_id),
                session.requester,
                session.message_type
            )));
        }
        Ok(())
    }
    fn post_sign(&self, _session: &SessionInfo, _signature: &[u8; 64]) {}
}

/// Combined pre-sign policy for hybrid Nostr + Bitcoin groups (#529): refuses
/// unstructured `"raw"` requests AND requires a structured payload on every
/// other request so the label always maps to a recomputable body. This is
/// the recommended production policy once all group participants understand
/// structured payloads; the two hooks compose but bundling them here saves
/// operators from wiring both by hand.
pub struct RefuseRawAndRequireStructuredHooks;

impl SigningHooks for RefuseRawAndRequireStructuredHooks {
    fn pre_sign(&self, session: &SessionInfo) -> Result<()> {
        RefuseRawSignatureHooks.pre_sign(session)?;
        RequireStructuredPayloadHooks.pre_sign(session)?;
        Ok(())
    }
    fn post_sign(&self, _session: &SessionInfo, _signature: &[u8; 64]) {}
}

/// Hooks for `frost network serve`: optionally refuse `message_type="raw"`
/// signing requests (see [`RefuseRawSignatureHooks`]), and optionally
/// auto-approve OPRF evaluation requests.
///
/// Auto-approving the OPRF oracle is the explicit operator policy the default-DENY
/// `approve_oprf_eval` requires. The real and ONLY security boundary for auto-approve
/// is VERIFIED TPM attestation of the requester (AK pinning plus PCR correctness;
/// `NotConfigured` is rejected, so the oracle fails closed) combined with this explicit
/// opt-in. Safety rests primarily on WHO is answered, not on how many evals occur.
/// On a holder that carries the full public-key package, peer admission binds a
/// claimed share index to the group's CANONICAL verifying share plus a proof of the
/// member secret (see `handle_announce`), so an attacker who knows only the public
/// `(group_pubkey, identifier)` cannot register as arbitrary member identities: only
/// a real holder of member index N is admitted as N. (A holder whose share was
/// imported carries only its own verifying share and falls back to the proof gate
/// for indices it cannot validate.) The per-requester rate limiter keys on the
/// admitted transport pubkey and is
/// best-effort abuse control against a genuinely-admitted holder's accidental or
/// naive over-querying, NOT a barrier against a compromised member (who is already
/// inside the trust boundary).
///
/// RESIDUAL BRUTE-FORCE RISK: with auto-approve on, VERIFIED attestation is the
/// SOLE human-free gate on evaluations. The per-requester rate limiter keys on
/// the admitted transport pubkey, which an admitted peer can rotate to reset its
/// bucket, so it does not bound the total number of evaluations. A single
/// compromised-but-Verified holder can therefore obtain effectively unbounded
/// evaluations of the fixed, low-entropy OPRF unlock input, which is exactly the
/// oracle a brute-force / offline-dictionary attack on that input needs; the
/// human-gated flow (auto-approve off) is what otherwise caps attempts. This is
/// a deliberate trade-off for unattended holders, not a bug. Enable it ONLY where
/// every Verified peer is fully trusted to hold the vault, and pin a strict PCR
/// policy so attestation actually constrains WHO is admitted. An absolute
/// per-input evaluation cap independent of requester identity would be a useful
/// defense-in-depth here and is worth adding before relying on this at scale.
///
/// This flag lets an autonomous holder (e.g. a replica) answer
/// verified requests unattended; leave it off for a holder that gates each evaluation
/// behind a human (e.g. a phone).
pub struct ServeHooks {
    pub refuse_raw_sign: bool,
    pub require_structured_payload: bool,
    pub auto_approve_oprf_eval: bool,
    /// Where and how much this node will co-sign a key-path spend of the
    /// group's taproot outputs for, unattended. The default refuses every
    /// spend; see [`KeySpendPolicy`](crate::KeySpendPolicy).
    pub key_path_spend: crate::KeySpendPolicy,
    /// Rolling total across the spends `key_path_spend` approves, so a member
    /// that passes the per-spend bounds cannot simply pass them again. Kept in
    /// a file when opened with one, so a restart resumes it, and it bounds this
    /// node rather than the group; see [`KeySpendWindow`](crate::KeySpendWindow).
    pub spend_window: crate::KeySpendWindow,
}

impl SigningHooks for ServeHooks {
    fn pre_sign(&self, session: &SessionInfo) -> Result<()> {
        // Delegate to the shared raw-sign policy so the predicate and message stay
        // centralized rather than duplicated here.
        if self.refuse_raw_sign {
            RefuseRawSignatureHooks.pre_sign(session)?;
        }
        if self.require_structured_payload {
            RequireStructuredPayloadHooks.pre_sign(session)?;
        }
        Ok(())
    }
    fn post_sign(&self, _session: &SessionInfo, _signature: &[u8; 64]) {}
    fn approve_oprf_eval(
        &self,
        _requester_share_index: u16,
        _session_id: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        let approve = self.auto_approve_oprf_eval;
        Box::pin(async move { approve })
    }
    fn approve_key_path_spend(&self, session: &SessionInfo) -> bool {
        self.approved_key_path_spend(session).is_some()
    }
}

impl ServeHooks {
    /// [`SigningHooks::approve_key_path_spend`], returning what an approved
    /// spend moves so a caller can show the operator where the money went.
    pub fn approved_key_path_spend(&self, session: &SessionInfo) -> Option<crate::Approved> {
        match self
            .key_path_spend
            .approve(session.structured_payload.as_deref())
        {
            Ok(approved) => {
                // Charged at approval, which is not the same as at signature.
                // Nothing the per-spend bounds refused is charged, but a session
                // that fails after this point is: a `pre_sign` refusal (the kill
                // switch, a human prompt), a stale nonce, an incomplete
                // pre-exchange, or a requester that simply stops. Those cost
                // budget with no signature. A retry of the SAME transaction is
                // free, since its txid is already recorded and the increase is
                // zero; what pays again is a rebuild, so a fee bump is a new
                // txid charged in full.
                //
                // That is deliberate rather than merely convenient. Charging
                // here keeps the check and the record under one lock, so two
                // concurrent sessions cannot both see room and both sign.
                // Charging at `post_sign` would be exact but racy, and there is
                // no failure hook to release a reservation from, so the
                // alternative is over-counting rather than exactness.
                if !self
                    .spend_window
                    .check_and_record(approved.txid, approved.leaving)
                {
                    warn!(
                        session_id = %hex::encode(session.session_id),
                        requester = session.requester,
                        leaving_sats = approved.leaving.to_sat(),
                        recorded_sats = self.spend_window.recorded().to_sat(),
                        txid = %approved.txid,
                        "Refusing to co-sign a key-path spend: it does not fit the rolling window"
                    );
                    return None;
                }
                // An unattended node logs what it co-signed, not only what it
                // refused: the operator has no other record of where the
                // group's money went.
                // Satoshis, matching the flags the operator set, and the fee
                // alongside them because that is the quantity a compromised
                // member can destroy within policy.
                info!(
                    session_id = %hex::encode(session.session_id),
                    requester = session.requester,
                    consumed_sats = approved.consumed.to_sat(),
                    leaving_sats = approved.leaving.to_sat(),
                    paid_sats = approved.paid.to_sat(),
                    change_sats = approved.change.to_sat(),
                    fee_sats = approved.fee.to_sat(),
                    change_index = ?approved.change_index,
                    "Co-signing a key-path spend within policy"
                );
                Some(approved)
            }
            Err(reason) => {
                // Logged here rather than returned: the requester is told only
                // that this co-signer declined, so a member probing for the
                // allowlist and the cap learns nothing from the refusals.
                warn!(
                    session_id = %hex::encode(session.session_id),
                    requester = session.requester,
                    reason,
                    "Refusing to co-sign a key-path spend"
                );
                None
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct HealthCheckResult {
    pub responsive: Vec<u16>,
    pub unresponsive: Vec<u16>,
}

/// Maximum age for announcement timestamps (5 minutes)
pub(crate) const ANNOUNCE_MAX_AGE_SECS: u64 = 300;
/// Maximum clock skew tolerance for future timestamps (30 seconds)
pub(crate) const ANNOUNCE_MAX_FUTURE_SECS: u64 = 30;
/// Maximum time to wait for a TPM quote during announce before failing closed.
/// The TPM `quote()` is a blocking hardware call; bounding it keeps a wedged or
/// slow TPM from stalling the inbound message-processing loop.
const ANNOUNCE_QUOTE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the early-exit liveness ping re-checks for pongs while waiting.
const LIVENESS_PING_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Upper bound on how long a holder blocks the inbound-message loop waiting for a subscriber to
/// confirm it durably sealed an OPRF enrollment share. Kept well under the default session timeout
/// so the loop is not deaf for a full session and the resulting ack still reaches the dealer inside
/// its own ack-wait. A real TPM/keystore seal completes in well under this; the bound exists to
/// catch a subscriber that never seals.
pub(crate) const OPRF_SEAL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);

/// Durable-custody ack-back channel for [`KfpNodeEvent::OprfShareReceived`]. The
/// subscriber that durably seals the share takes the sender and reports the seal
/// result; the holder acks the dealer only on a confirmed `true`. Wrapped in
/// `Arc<Mutex<Option<_>>>` so the broadcast event remains `Clone` while the
/// single-shot sender can be taken by exactly one subscriber.
pub type OprfShareSealAck = Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<bool>>>>;

#[derive(Clone)]
pub enum KfpNodeEvent {
    PeerDiscovered {
        share_index: u16,
        name: Option<String>,
    },
    PeerOffline {
        share_index: u16,
    },
    /// This node's share lacked the other members' verifying shares and has now
    /// learned the full set from their announces (checked against the group
    /// key). The application should store it with the share
    /// (`Keep::frost_store_verifying_shares`) so later starts bind at once.
    VerifyingSharesLearned {
        share_index: u16,
        verifying_shares: std::collections::BTreeMap<u16, [u8; 33]>,
    },
    /// An announce for this member index claimed another protocol version.
    /// Unverified (that version's proof cannot be checked) and reported once
    /// per index per run; every member must upgrade together to see each other.
    PeerVersionMismatch {
        share_index: u16,
        version: u8,
    },
    SigningStarted {
        session_id: [u8; 32],
    },
    SignatureComplete {
        session_id: [u8; 32],
        signature: [u8; 64],
    },
    /// A co-signer of a round this node requested is waiting on its human's
    /// approval, so the round stays open up to [`APPROVAL_ROUND_HARD_CAP`].
    CosignerApprovalPending {
        session_id: [u8; 32],
        share_index: u16,
    },
    SigningFailed {
        session_id: [u8; 32],
        error: String,
        /// Peer-reported error code (e.g. `stale_nonce`), used by the requester
        /// to decide whether the failure is recoverable in place or whether the
        /// offending peer should be excluded and the round failed over.
        code: String,
        /// Share index of the peer that reported the error, when resolvable.
        /// Carried structurally so failover can exclude exactly that peer
        /// without parsing it back out of the human-readable `error` string.
        offending_index: Option<u16>,
    },
    EcdhComplete {
        session_id: [u8; 32],
        shared_secret: Zeroizing<[u8; 32]>,
    },
    EcdhFailed {
        session_id: [u8; 32],
        error: String,
    },
    /// A holder received and accepted an OPRF evaluation request (emitted around
    /// the approval hook, before the partial is produced).
    OprfEvalRequested {
        session_id: [u8; 32],
        requester_index: u16,
    },
    /// The box collected a quorum of partials and derived the LUKS key locally.
    ///
    /// SECURITY: this carries the derived key on the shared broadcast bus, so any
    /// `subscribe()`er in-process sees it (the `Debug` impl redacts it, and it is
    /// never serialized to the wire). This mirrors `EcdhComplete`; prefer the
    /// `request_oprf_unlock` return value and do not log the event payload. See
    /// the follow-up to move both off the broadcast bus to a per-session channel.
    OprfUnlockComplete {
        session_id: [u8; 32],
        luks_key: Zeroizing<[u8; 32]>,
    },
    OprfUnlockFailed {
        session_id: [u8; 32],
        error: String,
    },
    /// A holder took custody of a validated OPRF secret key share from a trusted
    /// dealer. The node/app must seal `share` (TPM or keystore).
    ///
    /// SECURITY: this carries live key material on the shared broadcast bus; the
    /// `Debug` impl redacts it and it is never serialized to the wire. Prefer
    /// sealing it immediately and do not log the event payload.
    OprfShareReceived {
        dealer_index: u16,
        threshold: u16,
        total: u16,
        share: Zeroizing<Vec<u8>>,
        /// Durable-custody ack-back. The consumer that seals `share` MUST take the
        /// sender (`lock().take()`) and send `true` on a confirmed seal or `false`
        /// on failure. The holder withholds its enrollment ack to the dealer until
        /// it observes `true`: if every subscriber ignores the event the sender is
        /// dropped and the receiver resolves `Err`, so custody is reported failed
        /// rather than the dealer being told enrollment completed with nothing
        /// sealed. Wrapped so the broadcast event stays `Clone`; only one
        /// subscriber can take the single-shot sender.
        seal_ack: OprfShareSealAck,
    },
    /// The dealer collected an ack from every enrollment target.
    OprfEnrollComplete {
        session_id: [u8; 32],
    },
    OprfEnrollFailed {
        session_id: [u8; 32],
        error: String,
    },
    DescriptorProposed {
        session_id: [u8; 32],
    },
    DescriptorContributionNeeded {
        session_id: [u8; 32],
        policy: WalletPolicy,
        network: String,
        initiator_pubkey: PublicKey,
    },
    DescriptorContributed {
        session_id: [u8; 32],
        share_index: u16,
    },
    DescriptorReady {
        session_id: [u8; 32],
    },
    DescriptorComplete {
        session_id: [u8; 32],
        external_descriptor: String,
        internal_descriptor: String,
        network: String,
        policy_hash: [u8; 32],
        /// Monotonic version of the finalized descriptor (from the session
        /// policy). The persistence layer must record this rather than
        /// hard-coding [`keep_core::wallet::INITIAL_DESCRIPTOR_VERSION`] so
        /// migration lineage is preserved when this completion was a v2+
        /// descriptor.
        version: u32,
        policy: WalletPolicy,
    },
    DescriptorAcked {
        session_id: [u8; 32],
        share_index: u16,
        ack_count: usize,
        expected_acks: usize,
    },
    DescriptorNacked {
        session_id: [u8; 32],
        share_index: u16,
        reason: String,
    },
    DescriptorFailed {
        session_id: [u8; 32],
        error: String,
    },
    /// A peer announced a descriptor-migration link (old → new).
    /// Receivers should persist `previous_descriptor_hash` on the matching
    /// new descriptor record.
    DescriptorMigrateReceived {
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        old_descriptor_hash: [u8; 32],
        new_descriptor_hash: [u8; 32],
        new_version: u32,
    },
    XpubAnnounced {
        share_index: u16,
        recovery_xpubs: Vec<AnnouncedXpub>,
    },
    HealthCheckComplete {
        group_pubkey: [u8; 32],
        responsive: Vec<u16>,
        unresponsive: Vec<u16>,
    },
    PsbtProposed {
        session_id: [u8; 32],
        tier_index: u32,
    },
    PsbtSignatureNeeded {
        session_id: [u8; 32],
        tier_index: u32,
        initiator_pubkey: PublicKey,
    },
    PsbtSignatureReceived {
        session_id: [u8; 32],
        signer: crate::psbt_session::SignerId,
        signature_count: usize,
        threshold: u32,
    },
    PsbtFinalized {
        session_id: [u8; 32],
        txid: Option<[u8; 32]>,
    },
    PsbtAborted {
        session_id: [u8; 32],
        reason: String,
    },
    /// A verified duress beacon froze this holder: it now refuses OPRF
    /// evaluations (fail-closed) until an out-of-band operator clear. In-memory
    /// in inc2a; sticky persistence across reboot + the operator clear are
    /// inc2b/inc2c.
    DuressFrozen {
        beacon_pubkey: PublicKey,
    },
    /// A relay's live TLS handshake rejected the SPKI pin. The pool stays up
    /// on any other relay that connected, so this is the only signal that one
    /// relay is down because its certificate did not match.
    RelayPinRejected {
        relay_host: String,
        reason: PinRejection,
    },
    /// The OS RNG health check failed: three raw samples came back constant,
    /// repeated, or too close together. Signing is refused from here on. Not
    /// cleared at runtime, because the condition means the source this node
    /// draws every nonce from is untrustworthy, and resuming on a later sample
    /// that happens to look fine is how a reused nonce gets signed.
    EntropyDegraded,
}

impl std::fmt::Debug for KfpNodeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EcdhComplete { session_id, .. } => f
                .debug_struct("EcdhComplete")
                .field("session_id", &hex::encode(session_id))
                .field("shared_secret", &"[REDACTED]")
                .finish(),
            Self::PeerDiscovered { share_index, name } => f
                .debug_struct("PeerDiscovered")
                .field("share_index", share_index)
                .field("name", name)
                .finish(),
            Self::PeerOffline { share_index } => f
                .debug_struct("PeerOffline")
                .field("share_index", share_index)
                .finish(),
            Self::VerifyingSharesLearned {
                share_index,
                verifying_shares,
            } => f
                .debug_struct("VerifyingSharesLearned")
                .field("share_index", share_index)
                .field("members", &verifying_shares.len())
                .finish(),
            Self::PeerVersionMismatch {
                share_index,
                version,
            } => f
                .debug_struct("PeerVersionMismatch")
                .field("share_index", share_index)
                .field("version", version)
                .finish(),
            Self::SigningStarted { session_id } => f
                .debug_struct("SigningStarted")
                .field("session_id", &hex::encode(session_id))
                .finish(),
            Self::SignatureComplete {
                session_id,
                signature,
            } => f
                .debug_struct("SignatureComplete")
                .field("session_id", &hex::encode(session_id))
                .field("signature", &hex::encode(signature))
                .finish(),
            Self::CosignerApprovalPending {
                session_id,
                share_index,
            } => f
                .debug_struct("CosignerApprovalPending")
                .field("session_id", &hex::encode(session_id))
                .field("share_index", share_index)
                .finish(),
            Self::SigningFailed {
                session_id,
                error,
                code,
                offending_index,
            } => f
                .debug_struct("SigningFailed")
                .field("session_id", &hex::encode(session_id))
                .field("error", error)
                .field("code", code)
                .field("offending_index", offending_index)
                .finish(),
            Self::EcdhFailed { session_id, error } => f
                .debug_struct("EcdhFailed")
                .field("session_id", &hex::encode(session_id))
                .field("error", error)
                .finish(),
            Self::OprfEvalRequested {
                session_id,
                requester_index,
            } => f
                .debug_struct("OprfEvalRequested")
                .field("session_id", &hex::encode(session_id))
                .field("requester_index", requester_index)
                .finish(),
            Self::OprfUnlockComplete { session_id, .. } => f
                .debug_struct("OprfUnlockComplete")
                .field("session_id", &hex::encode(session_id))
                .field("luks_key", &"[REDACTED]")
                .finish(),
            Self::OprfUnlockFailed { session_id, error } => f
                .debug_struct("OprfUnlockFailed")
                .field("session_id", &hex::encode(session_id))
                .field("error", error)
                .finish(),
            Self::OprfShareReceived {
                dealer_index,
                threshold,
                total,
                ..
            } => f
                .debug_struct("OprfShareReceived")
                .field("dealer_index", dealer_index)
                .field("threshold", threshold)
                .field("total", total)
                .field("share", &"[REDACTED]")
                .finish(),
            Self::OprfEnrollComplete { session_id } => f
                .debug_struct("OprfEnrollComplete")
                .field("session_id", &hex::encode(session_id))
                .finish(),
            Self::OprfEnrollFailed { session_id, error } => f
                .debug_struct("OprfEnrollFailed")
                .field("session_id", &hex::encode(session_id))
                .field("error", error)
                .finish(),
            Self::DescriptorProposed { session_id } => f
                .debug_struct("DescriptorProposed")
                .field("session_id", &hex::encode(session_id))
                .finish(),
            Self::DescriptorContributionNeeded { session_id, .. } => f
                .debug_struct("DescriptorContributionNeeded")
                .field("session_id", &hex::encode(session_id))
                .finish(),
            Self::DescriptorContributed {
                session_id,
                share_index,
            } => f
                .debug_struct("DescriptorContributed")
                .field("session_id", &hex::encode(session_id))
                .field("share_index", share_index)
                .finish(),
            Self::DescriptorReady { session_id } => f
                .debug_struct("DescriptorReady")
                .field("session_id", &hex::encode(session_id))
                .finish(),
            Self::DescriptorComplete { session_id, .. } => f
                .debug_struct("DescriptorComplete")
                .field("session_id", &hex::encode(session_id))
                .finish(),
            Self::DescriptorAcked {
                session_id,
                share_index,
                ack_count,
                expected_acks,
            } => f
                .debug_struct("DescriptorAcked")
                .field("session_id", &hex::encode(session_id))
                .field("share_index", share_index)
                .field("ack_count", ack_count)
                .field("expected_acks", expected_acks)
                .finish(),
            Self::DescriptorNacked {
                session_id,
                share_index,
                reason,
            } => f
                .debug_struct("DescriptorNacked")
                .field("session_id", &hex::encode(session_id))
                .field("share_index", share_index)
                .field("reason", reason)
                .finish(),
            Self::DescriptorFailed { session_id, error } => f
                .debug_struct("DescriptorFailed")
                .field("session_id", &hex::encode(session_id))
                .field("error", error)
                .finish(),
            Self::DescriptorMigrateReceived {
                session_id,
                group_pubkey,
                old_descriptor_hash,
                new_descriptor_hash,
                new_version,
            } => f
                .debug_struct("DescriptorMigrateReceived")
                .field("session_id", &hex::encode(session_id))
                .field("group_pubkey", &hex::encode(group_pubkey))
                .field("old_descriptor_hash", &hex::encode(old_descriptor_hash))
                .field("new_descriptor_hash", &hex::encode(new_descriptor_hash))
                .field("new_version", new_version)
                .finish(),
            Self::XpubAnnounced {
                share_index,
                recovery_xpubs,
            } => f
                .debug_struct("XpubAnnounced")
                .field("share_index", share_index)
                .field("xpub_count", &recovery_xpubs.len())
                .finish(),
            Self::HealthCheckComplete {
                group_pubkey,
                responsive,
                unresponsive,
            } => f
                .debug_struct("HealthCheckComplete")
                .field("group_pubkey", &hex::encode(group_pubkey))
                .field("responsive", responsive)
                .field("unresponsive", unresponsive)
                .finish(),
            Self::PsbtProposed {
                session_id,
                tier_index,
            } => f
                .debug_struct("PsbtProposed")
                .field("session_id", &hex::encode(session_id))
                .field("tier_index", tier_index)
                .finish(),
            Self::PsbtSignatureNeeded {
                session_id,
                tier_index,
                ..
            } => f
                .debug_struct("PsbtSignatureNeeded")
                .field("session_id", &hex::encode(session_id))
                .field("tier_index", tier_index)
                .finish(),
            Self::PsbtSignatureReceived {
                session_id,
                signer,
                signature_count,
                threshold,
            } => f
                .debug_struct("PsbtSignatureReceived")
                .field("session_id", &hex::encode(session_id))
                .field("signer", signer)
                .field("signature_count", signature_count)
                .field("threshold", threshold)
                .finish(),
            Self::PsbtFinalized { session_id, txid } => f
                .debug_struct("PsbtFinalized")
                .field("session_id", &hex::encode(session_id))
                .field("txid", &txid.map(hex::encode))
                .finish(),
            Self::PsbtAborted { session_id, reason } => f
                .debug_struct("PsbtAborted")
                .field("session_id", &hex::encode(session_id))
                .field("reason", reason)
                .finish(),
            Self::DuressFrozen { beacon_pubkey } => f
                .debug_struct("DuressFrozen")
                .field("beacon_pubkey", beacon_pubkey)
                .finish(),
            Self::RelayPinRejected { relay_host, reason } => f
                .debug_struct("RelayPinRejected")
                .field("relay_host", relay_host)
                .field("reason", &reason.as_str())
                .finish(),
            Self::EntropyDegraded => f.write_str("EntropyDegraded"),
        }
    }
}

/// Map key is `(session_id, new_descriptor_hash)`; value is `created_at`.
pub(crate) type SeenDescriptorMigrates = RwLock<HashMap<([u8; 32], [u8; 32]), u64>>;

/// State recorded when a verified duress beacon freezes this holder. Carries the
/// beacon identity and nonce so a persistence layer can make the freeze sticky
/// across reboot and an operator clear (inc2c) can audit what it lifted. Serde-
/// serializable so `serve` can persist it to a state file and restore it on boot.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DuressFreeze {
    pub beacon_pubkey: PublicKey,
    pub nonce: [u8; 32],
    pub created_at: u64,
}

/// Injected sink that durably records a duress freeze the moment it happens, so a
/// restart cannot silently resume serving. Called synchronously inside the beacon
/// handler (right after the freeze is set) rather than off the event bus, so the
/// persist cannot be lost to broadcast lag. Must be best-effort and non-panicking;
/// implementations log their own failures.
pub type DuressPersister = Arc<dyn Fn(&DuressFreeze) + Send + Sync>;

pub struct KfpNode {
    pub(crate) keys: Keys,
    pub(crate) transport: Arc<dyn CosignTransport>,
    pub(crate) share: SharePackage,
    pub(crate) group_pubkey: [u8; 32],
    pub(crate) sessions: Arc<RwLock<SessionManager>>,
    pub(crate) nonce_pool: NoncePool,
    pub(crate) ecdh_sessions: Arc<RwLock<EcdhSessionManager>>,
    /// Dedicated OPRF key share for the threshold-OPRF unlock. SEPARATE from the
    /// FROST signing share: the holder applies this via
    /// `keep_core::oprf::unlock::evaluate`, never the signing share. `None` on a
    /// node that is not an OPRF holder, which then ignores eval requests.
    pub(crate) oprf_key_share: Option<keep_core::oprf::threshold::KeyShare>,
    /// Box-side OPRF unlock sessions (initiator only). Holders keep no session.
    pub(crate) oprf_sessions: Arc<RwLock<OprfUnlockSessionManager>>,
    /// Per-requester sliding-window limiter guarding the holder eval oracle.
    pub(crate) oprf_rate_limiter: Arc<RwLock<OprfEvalRateLimiter>>,
    /// Dealer-side OPRF enrollment sessions (trusted-dealer share distribution).
    pub(crate) enroll_sessions: Arc<RwLock<OprfEnrollSessionManager>>,
    /// Holder-side pin of the only share index allowed to deal an OPRF enrollment to this node.
    /// `None` requires an explicit opt-out (`allow_unpinned_oprf_dealer`) and otherwise refuses
    /// enrollment fail-closed; setting it (to the box's index) refuses a share from any peer
    /// other than the designated dealer.
    pub(crate) expected_oprf_dealer: Option<u16>,
    /// Holder-side opt-out for the fail-closed dealer pin. In a trusted-dealer model only the box
    /// should deal shares, so with no `expected_oprf_dealer` pinned enrollment is refused unless
    /// this is explicitly set, which keeps the default secure while preserving open-enrollment
    /// flows (e.g. tests) that knowingly accept a share from any attested, authorized peer.
    pub(crate) allow_unpinned_oprf_dealer: bool,
    /// Resolved session timeout (configured or default). The dealer derives its enrollment/unlock
    /// ack wait from this so a short session timeout cannot expire the session before the wait,
    /// stranding completion. See [`KfpNode::dealer_wait_timeout`].
    pub(crate) session_timeout: Duration,
    pub(crate) descriptor_sessions: Arc<RwLock<DescriptorSessionManager>>,
    pub(crate) psbt_sessions: Arc<RwLock<PsbtSessionManager>>,
    pub(crate) peers: Arc<RwLock<PeerManager>>,
    pub(crate) policies: Arc<RwLock<HashMap<u16, PeerPolicy>>>,
    version_mismatch_reported: RwLock<HashSet<u16>>,
    /// Commitments from admitted participants that arrived before this node
    /// created the session (relays reorder events, and co-signers send their
    /// commitments to each other), applied when the session is created.
    #[allow(clippy::type_complexity)]
    pub(crate) early_commitments: RwLock<
        HashMap<
            [u8; 32],
            (
                std::time::Instant,
                Vec<(u16, frost_secp256k1_tr::round1::SigningCommitments)>,
            ),
        >,
    >,
    learned_verifying_shares: RwLock<learning::LearnedVerifyingShares>,
    /// Sign requests whose approval is waiting on a human, by session id.
    pending_approvals: RwLock<HashMap<[u8; 32], signing::PendingApproval>>,
    approval_tx: mpsc::Sender<signing::ApprovalOutcome>,
    approval_rx: TokioMutex<Option<mpsc::Receiver<signing::ApprovalOutcome>>>,
    approval_generation: std::sync::atomic::AtomicU64,
    /// Sign requests a human denied, by session id, with when (seconds), so a
    /// redelivered copy is not shown again.
    denied_approvals: RwLock<HashMap<[u8; 32], u64>>,
    /// Rounds this node requested that are still waiting for their signature.
    requested_rounds: RwLock<HashMap<[u8; 32], signing::RequestedRound>>,
    /// The latest proof of each admitted member, relayed in this node's
    /// announces so members whose share lacks the set can learn it.
    member_proofs: RwLock<BTreeMap<u16, MemberProof>>,
    pub(crate) hooks: RwLock<Arc<dyn SigningHooks>>,
    pub(crate) event_tx: broadcast::Sender<KfpNodeEvent>,
    shutdown_tx: Option<mpsc::Sender<()>>,
    shutdown_rx: TokioMutex<Option<mpsc::Receiver<()>>>,
    pub(crate) replay_window_secs: u64,
    pub(crate) audit_log: Arc<SigningAuditLog>,
    pin_reports: Arc<pin_report::PinReports>,
    expected_pcrs: Option<ExpectedPcrs>,
    /// Pinned policy for verifying peer TPM-quote attestation evidence. The
    /// parallel to `expected_pcrs` for the Nitro path; `None` means TPM quotes
    /// are not configured and appraise to `NotConfigured`.
    tpm_attestation_policy: Option<TpmAttestationPolicy>,
    /// Pinned duress-beacon pubkey(s) for this group. A gift-wrapped beacon is only
    /// actioned if `verify_unwrapped_duress_beacon` succeeds against one of these.
    /// `None`/empty means duress beacons are not configured and are ignored
    /// (receiving one grants no trust on its own).
    duress_beacon_pins: Option<Vec<PublicKey>>,
    /// Set once a valid, fresh duress beacon is verified: this holder is FROZEN
    /// and refuses co-signing and OPRF evaluations (fail-closed). The freeze is
    /// also the dedup , once set, `handle_gift_wrap` short-circuits, so a
    /// re-broadcast neither re-alerts nor does redundant unwrap/verify work.
    /// Sticky across reboot via the optional persister + the operator clear.
    duress_freeze: RwLock<Option<DuressFreeze>>,
    /// Latched once the OS RNG health check fails. Sticky for the life of the
    /// process: see [`KfpNodeEvent::EntropyDegraded`].
    entropy_degraded: std::sync::atomic::AtomicBool,
    /// Optional durable sink for the freeze (see [`DuressPersister`]). `None`
    /// means the freeze is in-memory only (lost on restart).
    duress_persister: Option<DuressPersister>,
    /// Producer side: when set, every announce carries a fresh TPM quote bound to
    /// it. `None` means this node attaches no TPM attestation to its announces.
    announce_attestor: Option<Arc<dyn AnnounceAttestor>>,
    /// In-flight background re-announce, if any. Holds at most one task: a new
    /// `spawn_announce` is suppressed while this one is unfinished, so a slow TPM
    /// quote cannot pile up concurrent quotes, concurrent signing-share copies,
    /// or emit duplicate same-second announces. Aborted both when `run` exits and
    /// on drop; the abort is best-effort cancellation (the task ends on its next
    /// poll, so an announce already mid-send may still reach the relay) that bounds
    /// how long a queued announce keeps its share copy alive after shutdown.
    announce_task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub(crate) seen_xpub_announces: RwLock<HashSet<(u16, u64, [u8; 32])>>,
    /// Per-peer de-duplication for `NonceCommitment` broadcasts, keyed by
    /// `(share_index, content_hash)` where `content_hash` covers the sorted
    /// nonce_id/commitment set. Keying on content rather than the sender
    /// controlled `created_at` avoids dropping distinct same-second batches and
    /// stops a peer forcing repeated secp256k1 deserialization by perturbing the
    /// timestamp. Value is `created_at` for time-based retention.
    pub(crate) seen_nonce_commitments: RwLock<HashMap<(u16, [u8; 32]), u64>>,
    /// Holder-side de-duplication for `OprfEnroll` deliveries, keyed by
    /// `(dealer_index, session_id)` so a relay redelivering the same enrollment
    /// inside the replay window cannot re-emit live key material on the broadcast
    /// bus or re-ack. The `dealer_index` is bound to the sender pubkey by
    /// `verify_peer_share_index` before insertion. Value is `created_at` for
    /// replay-window pruning.
    pub(crate) seen_oprf_enrolls: RwLock<HashMap<(u16, [u8; 32]), u64>>,
    /// Per-session de-duplication for `DescriptorMigrate` link broadcasts.
    /// Keyed by `(session_id, new_descriptor_hash)` so an attacker cannot
    /// bypass dedupe by perturbing `created_at`. Value is `created_at` for
    /// replay-window pruning.
    pub(crate) seen_descriptor_migrates: SeenDescriptorMigrates,
    pub(crate) descriptor_proposers: RwLock<HashSet<u16>>,
    pub(crate) psbt_proposers: RwLock<HashSet<u16>>,
    pub(crate) local_recovery_xpubs: RwLock<Vec<AnnouncedXpub>>,
    pub(crate) descriptor_lookup: Option<Arc<dyn PersistedDescriptorLookup>>,
    /// Where the group's stored wallet versions are read from to resolve a
    /// sign request's wallet chain. `None` knows no stored version.
    pub(crate) wallet_descriptor_source: Option<WalletDescriptorSource>,
    /// The wallet chains of the stored versions at the last successful read,
    /// used when a later read fails (a locked vault), so a node that once knew
    /// a chain keeps signing on it.
    pub(crate) known_wallet_chains: RwLock<Option<signing::StoredWalletChains>>,
    pub(crate) recovery_signer_registry:
        Option<Arc<dyn crate::recovery_signers::RecoverySignerRegistry>>,
}

impl Drop for KfpNode {
    fn drop(&mut self) {
        // `KeyShare` is `Copy + Zeroize` but not `ZeroizeOnDrop`, so the stored OPRF key share
        // would otherwise linger in memory after the node is released. Wipe it explicitly.
        if let Some(share) = self.oprf_key_share.as_mut() {
            use zeroize::Zeroize;
            share.zeroize();
        }
        // If `run` was cancelled (its future dropped) rather than shutdown-signalled,
        // its run-exit abort never ran; cancel any orphaned announce task here so it
        // stops holding its `Zeroizing` signing-share copy.
        if let Some(handle) = self
            .announce_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

/// Strip control characters, clamp to `MAX_NACK_REASON_LENGTH`, and return a
/// placeholder when the result is empty. Shared between descriptor and PSBT
/// coordination paths, which both accept peer-supplied reason strings.
pub(crate) fn sanitize_reason(reason: &str) -> String {
    let mut sanitized = String::new();
    for c in reason.chars().filter(|c| !c.is_control()) {
        if sanitized.len() + c.len_utf8() > MAX_NACK_REASON_LENGTH {
            break;
        }
        sanitized.push(c);
    }
    if sanitized.is_empty() {
        "no reason given".to_string()
    } else {
        sanitized
    }
}

/// Owned inputs for building and sending one announce, extracted from a
/// `&KfpNode` so the slow part (TPM quote + relay send) can run off the node's
/// event loop without borrowing it. The `SharePackage` is `ZeroizeOnDrop` and
/// not `Clone`, so its signing share is serialized here into a `Zeroizing`
/// buffer wiped on drop. Running off-loop trades away the old ordering that
/// produced the quote *before* materializing the share: this copy is now
/// resident for the full quote round-trip (up to `ANNOUNCE_QUOTE_TIMEOUT`).
/// The marginal exposure is bounded: the original share is resident in
/// `self.share` for the node's lifetime regardless, and `spawn_announce`'s
/// single-flight guard keeps at most one such copy alive at a time.
/// The same bounded-exposure argument covers the `keys` clone: it carries the
/// Nostr identity secret and is resident for the same quote round-trip, but the
/// original is held in `self.keys` for the node's lifetime regardless and the
/// single-flight guard bounds it to one copy at a time.
struct AnnounceJob {
    keys: Keys,
    transport: Arc<dyn CosignTransport>,
    group_pubkey: [u8; 32],
    share_index: u16,
    name: String,
    signing_share: Zeroizing<[u8; 32]>,
    verifying_share: [u8; 33],
    attestor: Option<Arc<dyn AnnounceAttestor>>,
    rendezvous: Vec<PublicKey>,
    member_proofs: Vec<MemberProof>,
}

impl KfpNode {
    pub async fn new(share: SharePackage, relays: Vec<String>) -> Result<Self> {
        Self::with_nonce_store(share, relays, None, None, None).await
    }

    pub async fn new_with_proxy(
        share: SharePackage,
        relays: Vec<String>,
        proxy: SocketAddr,
    ) -> Result<Self> {
        Self::with_nonce_store(share, relays, None, Some(proxy), None).await
    }

    /// Relay connections with the SPKI pin enforced on the live socket.
    /// Prefer this over [`Self::new`] wherever a pin store is available.
    pub async fn new_pinned(
        share: SharePackage,
        relays: Vec<String>,
        proxy: Option<SocketAddr>,
        pinning: TlsPinning,
    ) -> Result<Self> {
        Self::with_nonce_store_pinned(share, relays, None, proxy, None, Some(pinning)).await
    }

    /// Relay connections with standard CA validation only. Any SPKI pin
    /// enforced by a caller's pre-flight probe does not cover these sockets;
    /// use [`Self::new_pinned`] or [`Self::with_nonce_store_pinned`] for that.
    pub async fn with_nonce_store(
        share: SharePackage,
        relays: Vec<String>,
        nonce_store: Option<Arc<dyn NonceStore>>,
        proxy: Option<SocketAddr>,
        session_timeout: Option<Duration>,
    ) -> Result<Self> {
        Self::with_nonce_store_pinned(share, relays, nonce_store, proxy, session_timeout, None)
            .await
    }

    pub async fn with_nonce_store_path(
        share: SharePackage,
        relays: Vec<String>,
        nonce_store_path: &Path,
    ) -> Result<Self> {
        let store = FileNonceStore::new(nonce_store_path)?;
        Self::with_nonce_store(
            share,
            relays,
            Some(Arc::new(store) as Arc<dyn NonceStore>),
            None,
            None,
        )
        .await
    }

    /// As [`Self::with_nonce_store`], but with the relay sockets enforcing the
    /// SPKI pin inside their own TLS handshake. This is the variant that closes
    /// the probe-vs-connect gap; see [`crate::PinnedWebSocketTransport`].
    pub async fn with_nonce_store_pinned(
        share: SharePackage,
        relays: Vec<String>,
        nonce_store: Option<Arc<dyn NonceStore>>,
        proxy: Option<SocketAddr>,
        session_timeout: Option<Duration>,
        pinning: Option<TlsPinning>,
    ) -> Result<Self> {
        for relay in &relays {
            let validate = if ALLOW_INTERNAL_HOSTS {
                validate_relay_url_allow_internal
            } else {
                validate_relay_url
            };
            validate(relay).map_err(|e| {
                FrostNetError::Transport(format!("Rejected relay URL {relay}: {e}"))
            })?;
        }

        require_learnable_verifying_shares(&share)?;
        let keys = derive_keys_from_share(&share)?;
        // The hook has to be installed before connect: that is when a mismatch
        // on one relay happens, and this wait still succeeds if another relay
        // connects. The reports buffer holds the event until someone subscribes.
        let pin_reports = Arc::new(pin_report::PinReports::new());
        let pinning = pinning.map(|p| p.on_pin_failure(pin_reports.hook()));
        let transport = match NostrTransport::connect(
            keys.clone(),
            &relays,
            proxy,
            default_relay_opts(),
            pinning,
        )
        .await
        {
            Ok(transport) => Arc::new(transport) as Arc<dyn CosignTransport>,
            // Every relay was refused. Dropping `pin_reports` here used to
            // turn a pin mismatch into an undifferentiated timeout.
            Err(e) => return Err(pin_reports.annotate(e)),
        };

        let node = Self::assemble(
            share,
            keys,
            transport,
            nonce_store,
            session_timeout,
            Arc::clone(&pin_reports),
        )?;
        pin_reports.attach(node.event_tx.clone(), Arc::clone(&node.audit_log));
        Ok(node)
    }

    /// Synchronous assembly of a [`KfpNode`] from an already-connected
    /// transport. Split out of [`Self::with_nonce_store`] so alternate
    /// transports (e.g. an in-process test bus) can reuse the identical
    /// wiring without a live relay connection.
    fn assemble(
        share: SharePackage,
        keys: Keys,
        transport: Arc<dyn CosignTransport>,
        nonce_store: Option<Arc<dyn NonceStore>>,
        session_timeout: Option<Duration>,
        pin_reports: Arc<pin_report::PinReports>,
    ) -> Result<Self> {
        let descriptor_manager = match session_timeout {
            Some(t) => DescriptorSessionManager::with_timeout(t)?,
            None => DescriptorSessionManager::new(),
        };

        let psbt_manager = match session_timeout {
            Some(t) => PsbtSessionManager::with_timeout(t)?,
            None => PsbtSessionManager::new(),
        };

        let group_pubkey = *share.group_pubkey();
        let our_index = share.metadata.identifier;
        let (event_tx, _) = broadcast::channel(1000);
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
        let (approval_tx, approval_rx) = mpsc::channel(signing::MAX_PENDING_APPROVALS);

        let mut session_manager = match nonce_store {
            Some(store) => {
                info!(
                    consumed_count = store.count(),
                    "Loaded nonce consumption store"
                );
                SessionManager::new().with_nonce_store(store)
            }
            None => SessionManager::new(),
        };
        if let Some(t) = session_timeout {
            session_manager = session_manager.with_timeout(t);
        }

        let ecdh_manager = match session_timeout {
            Some(t) => EcdhSessionManager::new().with_timeout(t),
            None => EcdhSessionManager::new(),
        };

        let oprf_manager = match session_timeout {
            Some(t) => OprfUnlockSessionManager::new().with_timeout(t),
            None => OprfUnlockSessionManager::new(),
        };

        let enroll_manager = match session_timeout {
            Some(t) => OprfEnrollSessionManager::new().with_timeout(t),
            None => OprfEnrollSessionManager::new(),
        };
        // Mirror the managers' own default so the dealer ack wait tracks the
        // configured session lifetime rather than a hardcoded constant.
        let resolved_session_timeout = session_timeout.unwrap_or(Duration::from_secs(30));

        let audit_hmac_key = derive_audit_hmac_key(&keys, &group_pubkey);
        let audit_log = Arc::new(SigningAuditLog::new(*audit_hmac_key));

        Ok(Self {
            keys,
            transport,
            share,
            group_pubkey,
            sessions: Arc::new(RwLock::new(session_manager)),
            nonce_pool: NoncePool::new(),
            ecdh_sessions: Arc::new(RwLock::new(ecdh_manager)),
            oprf_key_share: None,
            oprf_sessions: Arc::new(RwLock::new(oprf_manager)),
            oprf_rate_limiter: Arc::new(RwLock::new(OprfEvalRateLimiter::new())),
            enroll_sessions: Arc::new(RwLock::new(enroll_manager)),
            expected_oprf_dealer: None,
            allow_unpinned_oprf_dealer: false,
            session_timeout: resolved_session_timeout,
            descriptor_sessions: Arc::new(RwLock::new(descriptor_manager)),
            psbt_sessions: Arc::new(RwLock::new(psbt_manager)),
            peers: Arc::new(RwLock::new(PeerManager::new(our_index))),
            policies: Arc::new(RwLock::new(HashMap::new())),
            version_mismatch_reported: RwLock::new(HashSet::new()),
            early_commitments: RwLock::new(HashMap::new()),
            learned_verifying_shares: RwLock::new(learning::LearnedVerifyingShares::default()),
            pending_approvals: RwLock::new(HashMap::new()),
            approval_tx,
            approval_rx: TokioMutex::new(Some(approval_rx)),
            approval_generation: std::sync::atomic::AtomicU64::new(0),
            denied_approvals: RwLock::new(HashMap::new()),
            requested_rounds: RwLock::new(HashMap::new()),
            member_proofs: RwLock::new(BTreeMap::new()),
            hooks: RwLock::new(Arc::new(NoOpHooks)),
            event_tx,
            shutdown_tx: Some(shutdown_tx),
            shutdown_rx: TokioMutex::new(Some(shutdown_rx)),
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            audit_log,
            pin_reports,
            expected_pcrs: None,
            tpm_attestation_policy: None,
            duress_beacon_pins: None,
            duress_freeze: RwLock::new(None),
            entropy_degraded: std::sync::atomic::AtomicBool::new(false),
            duress_persister: None,
            announce_attestor: None,
            announce_task: std::sync::Mutex::new(None),
            seen_xpub_announces: RwLock::new(HashSet::new()),
            seen_nonce_commitments: RwLock::new(HashMap::new()),
            seen_oprf_enrolls: RwLock::new(HashMap::new()),
            seen_descriptor_migrates: RwLock::new(HashMap::new()),
            descriptor_proposers: RwLock::new(HashSet::new()),
            psbt_proposers: RwLock::new(HashSet::new()),
            local_recovery_xpubs: RwLock::new(Vec::new()),
            descriptor_lookup: None,
            wallet_descriptor_source: None,
            known_wallet_chains: RwLock::new(None),
            recovery_signer_registry: None,
        })
    }

    /// Build a node over a caller-supplied [`CosignTransport`], bypassing the
    /// relay connection. Test-only: lets an in-process bus stand in for nostr.
    #[cfg(feature = "testing")]
    pub fn with_transport(
        share: SharePackage,
        transport: Arc<dyn CosignTransport>,
        nonce_store: Option<Arc<dyn NonceStore>>,
        session_timeout: Option<Duration>,
    ) -> Result<Self> {
        require_learnable_verifying_shares(&share)?;
        let keys = derive_keys_from_share(&share)?;
        Self::assemble(
            share,
            keys,
            transport,
            nonce_store,
            session_timeout,
            Arc::new(pin_report::PinReports::new()),
        )
    }

    /// Attach the persisted descriptor store. Unless a source was attached
    /// with [`Self::with_wallet_descriptor_source`], its
    /// [`PersistedDescriptorLookup::wallet_descriptors_for`] is also where the
    /// wallet chains a sign request may name are resolved from.
    pub fn with_descriptor_lookup(mut self, lookup: Arc<dyn PersistedDescriptorLookup>) -> Self {
        if self.wallet_descriptor_source.is_none() {
            let source = Arc::clone(&lookup);
            self.wallet_descriptor_source =
                Some(Arc::new(move |group| source.wallet_descriptors_for(group)));
        }
        self.descriptor_lookup = Some(lookup);
        self
    }

    /// Resolve the wallet chains a sign request may name from `source`, for a
    /// node that has a descriptor store but no [`PersistedDescriptorLookup`].
    /// It is read on each request that derives a path, and the last chains a
    /// read returned stand in when a read fails.
    pub fn with_wallet_descriptor_source(mut self, source: WalletDescriptorSource) -> Self {
        self.wallet_descriptor_source = Some(source);
        self
    }

    /// Attach a registry mapping recovery-tier xpub fingerprints to external
    /// NIP-46 signers. Callers handling `PsbtSignatureNeeded` events use
    /// `resolve_recovery_signer` to look up the configured bunker URI for a
    /// given fingerprint.
    pub fn with_recovery_signer_registry(
        mut self,
        registry: Arc<dyn crate::recovery_signers::RecoverySignerRegistry>,
    ) -> Self {
        self.recovery_signer_registry = Some(registry);
        self
    }

    /// Resolve a recovery-tier xpub fingerprint to a registered external
    /// signer, or `None` if no registry is attached or the fingerprint has
    /// no entry.
    pub fn resolve_recovery_signer(
        &self,
        fingerprint: &str,
    ) -> Option<crate::recovery_signers::RecoverySignerHandle> {
        self.recovery_signer_registry
            .as_ref()
            .and_then(|r| r.resolve(fingerprint))
    }

    pub fn with_descriptor_session_store(
        self,
        store: Arc<dyn crate::descriptor_session::DescriptorSessionStore>,
    ) -> Self {
        {
            let mut sessions = self.descriptor_sessions.write();
            sessions.set_store(store);
            match sessions.load_persisted_sessions() {
                Ok(count) if count > 0 => {
                    info!(count, "Restored persisted descriptor sessions");
                }
                Err(e) => {
                    warn!("Failed to load persisted descriptor sessions: {e}");
                }
                _ => {}
            }
        }
        self
    }

    pub fn with_expected_pcrs(mut self, pcrs: ExpectedPcrs) -> Self {
        self.expected_pcrs = Some(pcrs);
        self
    }

    pub fn set_expected_pcrs(&mut self, pcrs: ExpectedPcrs) {
        self.expected_pcrs = Some(pcrs);
    }

    pub fn with_tpm_attestation_policy(mut self, policy: TpmAttestationPolicy) -> Self {
        self.tpm_attestation_policy = Some(policy);
        self
    }

    pub fn set_tpm_attestation_policy(&mut self, policy: TpmAttestationPolicy) {
        self.tpm_attestation_policy = Some(policy);
    }

    /// Pin the group's duress-beacon pubkey(s). A received duress beacon is only
    /// actioned (freeze) if it verifies against one of these. Without a pin,
    /// beacons are ignored.
    pub fn with_duress_beacon_pins(mut self, pins: Vec<PublicKey>) -> Self {
        self.duress_beacon_pins = Some(pins);
        self
    }

    pub fn set_duress_beacon_pins(&mut self, pins: Vec<PublicKey>) {
        self.duress_beacon_pins = Some(pins);
    }

    /// Install a durable sink that records the freeze the moment a beacon fires,
    /// making the freeze survive a restart. See [`DuressPersister`].
    pub fn set_duress_persister(&mut self, persister: DuressPersister) {
        self.duress_persister = Some(persister);
    }

    /// Restore a freeze persisted by a previous run (called at boot BEFORE
    /// serving). Fails closed: the holder starts frozen and refuses co-signing
    /// and OPRF evals until an out-of-band operator clear. Does NOT re-invoke the
    /// persister (the state is already durable) and is a no-op if already frozen.
    pub fn restore_duress_freeze(&self, freeze: DuressFreeze) {
        let mut guard = self.duress_freeze.write();
        if guard.is_none() {
            warn!(
                beacon = %freeze.beacon_pubkey,
                "Restored persisted DURESS freeze: refusing co-signing and OPRF evaluations until operator clear"
            );
            *guard = Some(freeze);
        }
    }

    /// Whether this holder is currently duress-frozen (refusing OPRF evals).
    pub fn is_duress_frozen(&self) -> bool {
        self.duress_freeze.read().is_some()
    }

    /// Whether the OS RNG has been observed failing its health check.
    ///
    /// Signing refuses while this holds. Nonce reuse from a degraded source
    /// recovers the signing share outright, so refusing to sign is the only
    /// answer that keeps the share safe; a node that cannot draw a trustworthy
    /// nonce has nothing useful left to do with one.
    pub fn is_entropy_degraded(&self) -> bool {
        self.entropy_degraded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether this failure should stop the node signing for good.
    ///
    /// Only a source that answered badly. A call that could not be completed is
    /// a different statement, closer to "out of descriptors" than to "the kernel
    /// is emitting constants", and latching on it turns a transient fault into
    /// an outage that only an operator can clear.
    pub(crate) fn latches_signing(e: keep_core::entropy::EntropyHealthError) -> bool {
        e == keep_core::entropy::EntropyHealthError::Degraded
    }

    /// Latch the degraded flag and alert. Idempotent: only the first observation
    /// emits, so a repeating probe cannot flood the event channel.
    pub(crate) fn mark_entropy_degraded(&self) {
        if self
            .entropy_degraded
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        // Refusing new work is not enough on its own. Detection lags the
        // degradation by up to one probe interval, so anything already in
        // flight may be holding nonces drawn inside that window, and a round
        // that reaches round 2 emits a share over one. Both are torn down here
        // rather than left to expire.
        //
        // Never a plain `write()`. This can be reached from a caller that
        // already holds the sessions lock, and `parking_lot`'s lock is neither
        // reentrant nor able to detect that, so a plain acquisition parks this
        // thread on itself while holding the global sessions lock and hangs
        // every other handler with it: the failure this function exists to
        // contain would become a node-wide outage. The wait covers ordinary
        // contention, which clears in microseconds, and gives up rather than
        // hang if the caller is the holder. Callers should still drop the lock
        // first, since giving up means in-flight sessions are left to the
        // expiry sweep instead of being torn down now.
        let abandoned = self
            .sessions
            .try_write_for(Duration::from_millis(100))
            .map(|mut sessions| sessions.abandon_all());
        self.nonce_pool.clear_own();

        match abandoned {
            Some(abandoned) => error!(
                abandoned_sessions = abandoned,
                "OS RNG HEALTH CHECK FAILED: refusing to sign, abandoning in-flight \
                 sessions and discarding pooled nonces. Nonces drawn from a degraded \
                 source can be reused, and a reused nonce recovers this node's \
                 signing share."
            ),
            None => error!(
                "OS RNG HEALTH CHECK FAILED: refusing to sign and discarding pooled \
                 nonces. Nonces drawn from a degraded source can be reused, and a \
                 reused nonce recovers this node's signing share. In-flight sessions \
                 could NOT be abandoned because the sessions lock stayed held, so they \
                 are left to the expiry sweep; signing is already refused, but a \
                 session that reaches round 2 before it expires would emit a share \
                 over a nonce from the degraded source."
            ),
        }
        if self.event_tx.send(KfpNodeEvent::EntropyDegraded).is_err() {
            warn!("no subscriber for the entropy alert; the signing refusal still holds");
        }
    }

    /// Draw this node's signing nonces, latching if the draw behind them was
    /// bad.
    ///
    /// This is the detector that watches the source the nonce actually comes
    /// from. [`Self::probe_entropy_health`] and the gate on each sign request
    /// read the latch; between a passing probe and the draw a moment later
    /// there is a window neither can see into, and a nonce drawn inside it is
    /// derived from the bytes without anything having looked at them. A nonce
    /// repeated across two messages recovers this node's signing share, so the
    /// window is worth closing even though it is narrow.
    pub(crate) fn commit_nonces(
        &self,
        share: &frost_secp256k1_tr::keys::SigningShare,
    ) -> Result<(
        frost_secp256k1_tr::round1::SigningNonces,
        frost_secp256k1_tr::round1::SigningCommitments,
    )> {
        keep_core::frost::commit_checked(share).map_err(|e| self.entropy_refusal("nonce draw", e))
    }

    /// Turn a failed entropy draw into the refusal, latching first when the
    /// source itself is what answered badly. Separate from the draw so the
    /// branch can be tested without a bad source, which the draw deliberately
    /// gives no way to supply.
    ///
    /// `PolicyViolation` to match every other entropy refusal in this crate, so
    /// that an operator filtering on it to find "this node refused to sign, its
    /// RNG is bad" sees the draw-time refusals too.
    pub(crate) fn entropy_refusal(
        &self,
        what: &str,
        e: keep_core::entropy::EntropyHealthError,
    ) -> FrostNetError {
        if Self::latches_signing(e) {
            self.mark_entropy_degraded();
        }
        FrostNetError::PolicyViolation(format!("{what}: {e}"))
    }

    /// Probe the OS RNG directly and latch if it is degraded.
    ///
    /// Runs on the tick where the pool needed nothing, so a node whose pool
    /// stays full still checks its RNG. Without this the only detector was a
    /// draw, and a draw only happens when there is a deficit: a healthy-looking
    /// idle node would never notice its source had failed.
    pub(crate) fn probe_entropy_health(&self) {
        if self.is_entropy_degraded() {
            return;
        }
        if let Err(e) = keep_core::entropy::check_entropy_health() {
            if Self::latches_signing(e) {
                self.mark_entropy_degraded();
            }
        }
    }

    /// The active duress freeze, if any (for alerting / persistence).
    pub fn duress_freeze(&self) -> Option<DuressFreeze> {
        self.duress_freeze.read().clone()
    }

    /// Verify a received duress beacon against this holder's pinned beacon
    /// pubkey(s) and, on a valid + fresh + unseen beacon, FREEZE: refuse OPRF
    /// evaluations and emit a `DuressFrozen` alert. Reaching this without a pin,
    /// or with a beacon that fails verification (wrong signer, wrong group,
    /// stale) or is a replay, is a no-op , receipt alone grants no trust.
    /// In-memory only (inc2a); sticky persistence + operator clear are
    /// inc2b/inc2c.
    /// Handle a received NIP-59 gift wrap (`kind:1059`): unwrap it with our node
    /// keys and, if it carries a duress beacon sealed by a PINNED beacon pubkey,
    /// freeze. Gift wraps that are not for us, not decryptable, or not a duress
    /// beacon are ignored. This is the metadata-private beacon receive path: the
    /// beacon has no fixed author or label on the wire, so we cannot filter for it
    /// by author , every gift wrap to us is unwrapped and re-verified here.
    async fn handle_gift_wrap(&self, event: &Event) -> Result<()> {
        // Already frozen: nothing more to do. Short-circuits BEFORE the unwrap so a
        // flood of gift wraps (including the sender's own re-broadcasts) cannot
        // force repeated nip44 decrypts once frozen. The freeze itself is the dedup.
        if self.is_duress_frozen() {
            return Ok(());
        }
        let pins = match self.duress_beacon_pins.as_deref() {
            Some(pins) if !pins.is_empty() => pins,
            _ => return Ok(()),
        };
        // Cheap size cap BEFORE the expensive unwrap. Our transport pubkey is
        // deterministically derivable from the public group data, so anyone with the
        // group npub can address `kind:1059` floods at us; each would otherwise force
        // a full ECDH + NIP-44 decrypt + two Schnorr verifies in `extract_rumor` on
        // the serial notification loop. A real beacon wraps a tiny rumor, so it is far
        // under this bound; an oversized payload is rejected here for the cost of a
        // length check. (Full unauthenticated-flood rate limiting is tracked
        // separately: naive dropping could starve a legitimate beacon.)
        const MAX_GIFT_WRAP_CONTENT: usize = MAX_MESSAGE_SIZE;
        if event.content.len() > MAX_GIFT_WRAP_CONTENT {
            return Ok(());
        }
        // Unwrap with our keys (the wrap is addressed to us). `extract_rumor`
        // decrypts the gift wrap + seal and verifies both signatures, returning the
        // seal author (`sender`) and the inner rumor.
        let unwrapped = match nostr_sdk::nips::nip59::extract_rumor(&self.keys, event).await {
            Ok(u) => u,
            Err(_) => return Ok(()),
        };
        let verified = pins.iter().find_map(|pin| {
            crate::event::verify_unwrapped_duress_beacon(
                &unwrapped.sender,
                &unwrapped.rumor,
                pin,
                &self.group_pubkey,
                self.replay_window_secs,
            )
            .ok()
            .map(|payload| (*pin, payload))
        });
        let (beacon_pubkey, payload) = match verified {
            Some(v) => v,
            None => return Ok(()),
        };
        // Freeze. The frozen short-circuit above makes this the first beacon we
        // act on (serial event handling, no concurrent writer), so a plain set is
        // correct; a re-broadcast is dropped by that short-circuit, not here.
        let freeze = DuressFreeze {
            beacon_pubkey,
            nonce: payload.nonce,
            created_at: payload.created_at,
        };
        *self.duress_freeze.write() = Some(freeze.clone());
        // Durably record the freeze (if configured) BEFORE alerting, so a crash
        // between freeze and alert still leaves the box frozen on the next boot.
        // The persister does blocking fsyncs; run it on the blocking pool and
        // await it. This gift-wrap handler still waits for the write (the freeze
        // is already set in memory, so that is fine), but the blocking I/O now
        // stalls a blocking-pool thread instead of the Tokio worker, so a slow or
        // hung disk no longer freezes the runtime worker and the other tasks it
        // drives. Awaiting keeps the durable write ordered before the alert.
        if let Some(persister) = self.duress_persister.clone() {
            let freeze = freeze.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || persister(&freeze)).await {
                warn!(error = %e, "duress persister task panicked or was cancelled");
            }
        }
        warn!(
            beacon = %beacon_pubkey,
            "DURESS BEACON verified: freezing co-signing and OPRF evaluations (fail-closed)"
        );
        if self
            .event_tx
            .send(KfpNodeEvent::DuressFrozen { beacon_pubkey })
            .is_err()
        {
            // The freeze itself already holds (state set above); only the operator
            // alert was dropped because no subscriber is listening. Surface it so a
            // missing alert is at least visible in the logs.
            warn!("DuressFrozen alert dropped: no active event subscriber");
        }
        Ok(())
    }

    /// Attach a TPM quote, produced by `attestor`, to every announce this node
    /// makes. The producer side of [`with_tpm_attestation_policy`]; see
    /// [`AnnounceAttestor`].
    pub fn with_announce_attestor(mut self, attestor: Arc<dyn AnnounceAttestor>) -> Self {
        self.announce_attestor = Some(attestor);
        self
    }

    pub fn set_announce_attestor(&mut self, attestor: Arc<dyn AnnounceAttestor>) {
        self.announce_attestor = Some(attestor);
    }

    pub fn require_attestation(&self) -> bool {
        self.expected_pcrs.is_some() || self.tpm_attestation_policy.is_some()
    }

    pub fn pubkey(&self) -> PublicKey {
        self.keys.public_key()
    }

    pub fn group_pubkey(&self) -> &[u8; 32] {
        &self.group_pubkey
    }

    pub fn share_index(&self) -> u16 {
        self.share.metadata.identifier
    }

    /// The [`crate::wallet_chain_id`] of the wallet chaincode stored with this
    /// node's share, which it signs on alongside the stored versions' chains.
    /// `None` when the share carries none.
    pub fn share_wallet_chain_id(&self) -> Option<[u8; 32]> {
        self.share
            .metadata
            .wallet_chaincode
            .as_ref()
            .map(crate::wallet_chain_id)
    }

    /// The node's already-decrypted share material, held in memory since init.
    /// Lets callers build a local signer without re-reading and re-decrypting
    /// from storage (which, on mobile, requires a biometric-gated key that is
    /// unavailable in a background service context).
    pub fn share_package(&self) -> &SharePackage {
        &self.share
    }

    /// Test-only: inject a fully-formed descriptor session directly into the
    /// node's session manager. Used by integration tests that need a
    /// `Complete` migration session as a precondition for sweep coordination,
    /// without running the full descriptor proposal/contribute/finalize/ACK
    /// flow.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_inject_descriptor_session(
        &self,
        session: crate::descriptor_session::DescriptorSession,
    ) {
        self.descriptor_sessions
            .write()
            .test_insert_session(session);
    }

    /// Test-only: inject a peer directly into the peer table, bypassing the
    /// announce/proof-of-share flow. Used by OPRF integration tests that need a
    /// requester peer present with a specific `AttestationStatus` (e.g.
    /// `Verified`) without standing up the full attestation machinery.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_inject_peer(&self, peer: Peer) {
        self.peers.write().add_peer(peer);
    }

    /// Test-only: override the attestation status of an already-known peer. The
    /// happy-path OPRF test discovers peers naturally, then flips the requester's
    /// status to `Verified` to satisfy the holder's strict attestation gate.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_set_peer_attestation(&self, share_index: u16, status: AttestationStatus) {
        if let Some(peer) = self.peers.write().get_peer_mut(share_index) {
            if matches!(status, AttestationStatus::Verified) {
                peer.last_attested = Some(std::time::Instant::now());
            }
            peer.attestation_status = status;
        }
    }

    /// Test-only: forget every peer's pre-exchanged nonce commitments, so the
    /// next round runs the interactive commitment exchange.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_clear_peer_nonce_pools(&self) {
        self.nonce_pool.clear_all_peers();
    }

    /// Test-only: run the attestation-evidence dispatch for an announce payload,
    /// to assert the appraised status (e.g. that unappraisable cross-type evidence
    /// is `Failed`, not silently `NotConfigured`).
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_attestation_status(
        &self,
        author: &PublicKey,
        payload: &AnnouncePayload,
    ) -> AttestationStatus {
        self.verify_announce_attestation(author, payload)
    }

    /// Test-only: drive the holder-side OPRF eval handler directly. Lets the
    /// negative-path tests assert on the returned `Result` (gate rejections,
    /// rate limiting, replay) without a full box round-trip.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub async fn test_handle_oprf_eval_request(
        &self,
        from: PublicKey,
        request: OprfEvalRequestPayload,
    ) -> Result<()> {
        self.handle_oprf_eval_request(from, request).await
    }

    /// Test-only: drive the holder-side gift-wrap (duress-beacon) handler directly,
    /// so tests can assert the freeze/no-freeze outcome without a relay round-trip.
    /// The event must be a NIP-59 gift wrap addressed to this node's transport key.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub async fn test_handle_gift_wrap(&self, event: &Event) -> Result<()> {
        self.handle_gift_wrap(event).await
    }

    /// Test-only: this node's transport public key, so a test can gift-wrap a
    /// beacon addressed to it.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_transport_pubkey(&self) -> PublicKey {
        self.keys.public_key()
    }

    /// Test-only: drive the holder-side OPRF enrollment handler directly. Lets the
    /// gate tests assert on the returned `Result` (attestation, replay, policy)
    /// without a full dealer round-trip.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub async fn test_handle_oprf_enroll(
        &self,
        from: PublicKey,
        payload: OprfEnrollPayload,
    ) -> Result<()> {
        self.handle_oprf_enroll(from, payload).await
    }

    pub fn set_replay_window(&mut self, secs: u64) {
        self.replay_window_secs = secs;
    }

    pub fn subscribe(&self) -> broadcast::Receiver<KfpNodeEvent> {
        let rx = self.event_tx.subscribe();
        self.pin_reports.flush();
        rx
    }

    pub fn audit_log(&self) -> &SigningAuditLog {
        &self.audit_log
    }

    pub fn online_peers(&self) -> usize {
        self.peers.read().online_count()
    }

    /// Online peers that can sign and announced `capability`.
    pub fn online_peers_with(&self, capability: &str) -> usize {
        self.peers
            .read()
            .get_signing_peers()
            .into_iter()
            .filter(|p| p.has_capability(capability))
            .count()
    }

    /// Number of our own pre-generated nonces currently available in the pool.
    pub fn nonce_pool_own_available(&self) -> usize {
        self.nonce_pool.own_available()
    }

    /// Number of pre-exchanged commitments pooled for the given peer.
    pub fn nonce_pool_peer_available(&self, share_index: u16) -> usize {
        self.nonce_pool.peer_available(share_index)
    }

    /// Per-relay connection state from the nostr pool. Empty when the transport
    /// has no relay sockets. Does not open connections.
    pub async fn relay_health(&self) -> Vec<RelayHealth> {
        self.transport.relay_health().await
    }

    pub fn peer_status(&self) -> Vec<(u16, PeerStatus, Option<String>, PublicKey)> {
        let peers = self.peers.read();
        let threshold = peers.offline_threshold();
        peers
            .all_peers()
            .iter()
            .map(|p| {
                // Report presence from the last-seen timeout, not the stored
                // status flag: a peer that simply stops announcing is never
                // explicitly marked offline, so the raw flag would stay
                // "online" forever (showing a vanished co-signer as available).
                let status = if p.is_online(threshold) {
                    PeerStatus::Online
                } else {
                    PeerStatus::Offline
                };
                (p.share_index, status, p.name.clone(), p.pubkey)
            })
            .collect()
    }

    /// The canonical verifying share for `payload`'s index from the set learned
    /// off members' announces, recording the announce (already proven by its
    /// author) until the set is complete. The set is accepted only once
    /// [`keep_core::frost::complete_verifying_shares`] checks it against the
    /// group key and this share; until then no peer is admitted. Also returns
    /// the held-back announces to admit when the set has just completed, and
    /// whether to announce in reply.
    #[allow(clippy::type_complexity)]
    fn learn_verifying_share(
        &self,
        pubkey: &PublicKey,
        payload: &AnnouncePayload,
    ) -> Result<(Option<[u8; 33]>, Vec<(PublicKey, AnnouncePayload)>, bool)> {
        let own_share: [u8; 33] = self
            .share
            .key_package()?
            .verifying_share()
            .serialize()
            .map_err(|e| {
                FrostNetError::Crypto(format!("Failed to serialize verifying share: {e}"))
            })?
            .as_slice()
            .try_into()
            .map_err(|_| FrostNetError::Crypto("Invalid verifying share length".into()))?;
        let context = keep_core::frost::VerifyingSetContext::new(&self.share)?;
        let mut learned = self.learned_verifying_shares.write();
        let outcome = match learned.offer(&self.share, own_share, *pubkey, payload) {
            Some(completed) => completed,
            None => learned.record(
                &self.share,
                &context,
                own_share,
                *pubkey,
                payload,
                std::time::Instant::now(),
            ),
        };
        match outcome {
            learning::Learning::Known => Ok((
                learned
                    .complete()
                    .and_then(|set| set.get(&payload.share_index).copied()),
                Vec::new(),
                false,
            )),
            learning::Learning::Pending { reciprocate } => Ok((None, Vec::new(), reciprocate)),
            learning::Learning::Completed { set, held } => {
                info!("Learned every member's verifying share from their announces");
                let _ = self.event_tx.send(KfpNodeEvent::VerifyingSharesLearned {
                    share_index: self.share.metadata.identifier,
                    verifying_shares: set.clone(),
                });
                Ok((set.get(&payload.share_index).copied(), held, false))
            }
        }
    }

    /// The verifying-share set learned from members' announces, once complete,
    /// for an application to store with a share that lacked it.
    pub fn learned_verifying_shares(&self) -> Option<std::collections::BTreeMap<u16, [u8; 33]>> {
        self.learned_verifying_shares.read().complete().cloned()
    }

    /// Transport keys of the admitted peers, each bound to the group's
    /// canonical verifying share for its index.
    pub fn bound_peer_transport_keys(&self) -> Vec<(u16, PublicKey)> {
        self.peers
            .read()
            .all_peers()
            .iter()
            .map(|p| (p.share_index, p.pubkey))
            .collect()
    }

    pub fn set_peer_policy(&self, policy: PeerPolicy) {
        self.policies.write().insert(policy.share_index, policy);
    }

    pub fn remove_peer_policy(&self, share_index: u16) {
        self.policies.write().remove(&share_index);
    }

    pub fn get_peer_policy(&self, share_index: u16) -> Option<PeerPolicy> {
        self.policies.read().get(&share_index).cloned()
    }

    fn policy_for(&self, pubkey: &PublicKey) -> Option<PeerPolicy> {
        let share_index = self.peers.read().get_peer_by_pubkey(pubkey)?.share_index;
        self.get_peer_policy(share_index)
    }

    pub async fn announce_xpubs(&self, recovery_xpubs: Vec<AnnouncedXpub>) -> Result<()> {
        let peer_pubkeys: Vec<PublicKey> = {
            let peers = self.peers.read();
            peers
                .get_online_peers()
                .iter()
                .filter(|p| self.can_send_to_index(p.share_index))
                .map(|p| p.pubkey)
                .collect()
        };

        // Canonicalize fingerprints to lowercase before persisting or sending
        // so protocol equality checks stay case-sensitive without surprises.
        let recovery_xpubs: Vec<AnnouncedXpub> = recovery_xpubs
            .into_iter()
            .map(|mut x| {
                x.fingerprint = x.fingerprint.to_ascii_lowercase();
                x
            })
            .collect();

        *self.local_recovery_xpubs.write() = recovery_xpubs.clone();

        let xpub_count = recovery_xpubs.len();
        let payload = XpubAnnouncePayload::new(
            self.group_pubkey,
            self.share.metadata.identifier,
            recovery_xpubs,
        );

        KfpMessage::XpubAnnounce(payload.clone())
            .validate()
            .map_err(|e| FrostNetError::Protocol(e.to_string()))?;

        let mut fail_count = 0usize;
        for pubkey in &peer_pubkeys {
            let event = KfpEventBuilder::xpub_announce(&self.keys, pubkey, payload.clone())?;
            if let Err(e) = self.transport.send_event(&event).await {
                warn!(peer = %pubkey, error = %e, "Failed to send xpub announcement");
                fail_count += 1;
            }
        }
        if fail_count == peer_pubkeys.len() && !peer_pubkeys.is_empty() {
            return Err(FrostNetError::Transport(
                "Failed to send xpub announcement to any peer".into(),
            ));
        }

        info!(
            share_index = self.share.metadata.identifier,
            xpub_count,
            peer_count = peer_pubkeys.len(),
            "Announced recovery xpubs"
        );
        Ok(())
    }

    pub fn get_peer_recovery_xpubs(&self, share_index: u16) -> Option<Vec<AnnouncedXpub>> {
        self.peers
            .read()
            .get_peer_recovery_xpubs(share_index)
            .map(|xpubs| xpubs.to_vec())
    }

    /// Install this node's dedicated OPRF key share, making it an OPRF-unlock
    /// holder and enabling `request_oprf_unlock` as an initiator. This is a
    /// separate key from the FROST signing share; the holder applies it only via
    /// `keep_core::oprf::unlock::evaluate`.
    pub fn set_oprf_key_share(&mut self, share: keep_core::oprf::threshold::KeyShare) {
        self.oprf_key_share = Some(share);
    }

    /// Builder form of [`set_oprf_key_share`](Self::set_oprf_key_share).
    pub fn with_oprf_key_share(mut self, share: keep_core::oprf::threshold::KeyShare) -> Self {
        self.oprf_key_share = Some(share);
        self
    }

    /// Pin the only share index permitted to deal an OPRF enrollment to this node (the box). When
    /// set, `handle_oprf_enroll` refuses a share from any other peer, even an attested one, so a
    /// compromised-but-attested group member cannot poison or overwrite this holder's share.
    pub fn with_expected_oprf_dealer(mut self, dealer_index: u16) -> Self {
        self.expected_oprf_dealer = Some(dealer_index);
        self
    }

    /// Setter form of [`with_expected_oprf_dealer`](Self::with_expected_oprf_dealer).
    pub fn set_expected_oprf_dealer(&mut self, dealer_index: u16) {
        self.expected_oprf_dealer = Some(dealer_index);
    }

    /// Opt out of the fail-closed dealer pin: accept an OPRF enrollment share from any attested,
    /// authorized peer when no `expected_oprf_dealer` is pinned. The default refuses unpinned
    /// enrollment because in a trusted-dealer model only the box should deal shares; set this only
    /// for deliberate open-enrollment flows that accept that weaker trust assumption.
    pub fn allow_unpinned_oprf_dealer(mut self, allow: bool) -> Self {
        self.allow_unpinned_oprf_dealer = allow;
        self
    }

    /// Setter form of [`allow_unpinned_oprf_dealer`](Self::allow_unpinned_oprf_dealer).
    pub fn set_allow_unpinned_oprf_dealer(&mut self, allow: bool) {
        self.allow_unpinned_oprf_dealer = allow;
    }

    /// Dealer-side wait for enrollment/unlock acks, derived from the configured session timeout so
    /// the wait and the session lifetime stay coupled: a short session timeout would otherwise
    /// expire the session before a hardcoded 30s wait elapsed, so the final ack would be refused as
    /// expired and completion would never fire.
    pub(crate) fn dealer_wait_timeout(&self) -> Duration {
        self.session_timeout
    }

    /// Holder-side bound on the inline wait for OPRF seal confirmation: the smaller of
    /// [`OPRF_SEAL_CONFIRM_TIMEOUT`] and half the session timeout, so a very short configured
    /// session timeout shrinks the wait too and the ack always lands inside the dealer's ack-wait
    /// window rather than arriving after the session has already expired.
    pub(crate) fn seal_confirm_timeout(&self) -> Duration {
        OPRF_SEAL_CONFIRM_TIMEOUT.min(self.session_timeout / 2)
    }

    pub fn set_descriptor_proposers(&self, indices: HashSet<u16>) {
        *self.descriptor_proposers.write() = indices;
    }

    pub fn descriptor_proposers(&self) -> HashSet<u16> {
        self.descriptor_proposers.read().clone()
    }

    pub fn set_psbt_proposers(&self, indices: HashSet<u16>) {
        *self.psbt_proposers.write() = indices;
    }

    pub fn psbt_proposers(&self) -> HashSet<u16> {
        self.psbt_proposers.read().clone()
    }

    pub fn set_hooks(&self, hooks: Arc<dyn SigningHooks>) {
        *self.hooks.write() = hooks;
    }

    /// Takes the peers lock, so it must not be called while holding it; use
    /// the `_index` variants with a peer already in hand.
    pub(crate) fn can_send_to(&self, pubkey: &PublicKey) -> bool {
        self.policy_for(pubkey).is_none_or(|p| p.allow_send)
    }

    /// Takes the peers lock, so it must not be called while holding it; use
    /// the `_index` variants with a peer already in hand.
    pub(crate) fn can_receive_from(&self, pubkey: &PublicKey) -> bool {
        self.policy_for(pubkey).is_none_or(|p| p.allow_receive)
    }

    pub(crate) fn can_send_to_index(&self, share_index: u16) -> bool {
        self.get_peer_policy(share_index)
            .is_none_or(|p| p.allow_send)
    }

    pub(crate) fn can_receive_from_index(&self, share_index: u16) -> bool {
        self.get_peer_policy(share_index)
            .is_none_or(|p| p.allow_receive)
    }

    pub(crate) fn invoke_post_sign_hook(&self, session_id: &[u8; 32], signature: &[u8; 64]) {
        let info = {
            let mut sessions = self.sessions.write();
            let info = sessions.get_session(session_id).map(SessionInfo::from);
            if info.is_some() {
                sessions.complete_session(session_id);
            }
            info
        };

        if let Some(info) = info {
            let hooks = self.hooks.read().clone();
            hooks.post_sign(&info, signature);
        }
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn select_eligible_peers(
        &self,
        threshold: usize,
        exclude: &[u16],
    ) -> Result<(Vec<u16>, Vec<(u16, PublicKey)>)> {
        self.select_eligible_peers_with(threshold, exclude, None)
    }

    /// [`Self::select_eligible_peers`] limited to peers that announced
    /// `capability`, when one is given.
    #[allow(clippy::type_complexity)]
    pub(crate) fn select_eligible_peers_with(
        &self,
        threshold: usize,
        exclude: &[u16],
        capability: Option<&str>,
    ) -> Result<(Vec<u16>, Vec<(u16, PublicKey)>)> {
        // Defensive: every real group has threshold >= 2 (split_key rejects t < 2), but guard against
        // a 0 threshold so the `threshold - 1` sample count below cannot underflow into a huge value
        // and panic. Fail closed.
        if threshold == 0 {
            return Err(FrostNetError::InsufficientPeers {
                needed: 0,
                available: 0,
            });
        }
        let selected_peers: Vec<Peer> = {
            let peers = self.peers.read();
            let eligible_peers: Vec<_> = peers
                .get_signing_peers()
                .into_iter()
                .filter(|p| !exclude.contains(&p.share_index))
                .filter(|p| capability.is_none_or(|c| p.has_capability(c)))
                .filter(|p| {
                    self.can_send_to_index(p.share_index)
                        && self.can_receive_from_index(p.share_index)
                })
                .collect();

            if eligible_peers.len() + 1 < threshold {
                return Err(FrostNetError::InsufficientPeers {
                    needed: threshold - 1,
                    available: eligible_peers.len(),
                });
            }

            eligible_peers
                .sample(&mut ::rand::rng(), threshold - 1)
                .copied()
                .cloned()
                .collect()
        };

        let participant_peers = selected_peers
            .iter()
            .map(|p| (p.share_index, p.pubkey))
            .collect();

        let mut participants: Vec<u16> = selected_peers.iter().map(|p| p.share_index).collect();
        participants.push(self.share.metadata.identifier);
        participants.sort();

        Ok((participants, participant_peers))
    }

    /// Extract everything needed to send one announce. Fast and synchronous (no
    /// TPM, no network), so it can run on the event loop without blocking it.
    fn announce_job(&self) -> Result<AnnounceJob> {
        let key_package = self
            .share
            .key_package()
            .map_err(|e| FrostNetError::Crypto(format!("Failed to get key package: {e}")))?;

        let verifying_share = key_package.verifying_share();
        let verifying_share_serialized = verifying_share.serialize().map_err(|e| {
            FrostNetError::Crypto(format!("Failed to serialize verifying share: {e}"))
        })?;
        let verifying_share: [u8; 33] = verifying_share_serialized
            .as_slice()
            .try_into()
            .map_err(|_| FrostNetError::Crypto("Invalid verifying share length".into()))?;

        let signing_share_serialized = Zeroizing::new(key_package.signing_share().serialize());
        let signing_share: Zeroizing<[u8; 32]> = Zeroizing::new(
            signing_share_serialized
                .as_slice()
                .try_into()
                .map_err(|_| FrostNetError::Crypto("Invalid signing share length".into()))?,
        );

        let own = self.share.metadata.identifier;
        let rendezvous = (1..=self.share.metadata.total_shares)
            .filter(|&i| i != own)
            .map(|i| rendezvous_address(&self.group_pubkey, i))
            .collect::<Result<Vec<_>>>()?;

        Ok(AnnounceJob {
            keys: self.keys.clone(),
            transport: Arc::clone(&self.transport),
            group_pubkey: self.group_pubkey,
            share_index: self.share.metadata.identifier,
            name: self.share.metadata.name.clone(),
            signing_share,
            verifying_share,
            attestor: self.announce_attestor.clone(),
            rendezvous,
            member_proofs: self.relayed_member_proofs(),
        })
    }

    /// Produce the (optional) TPM quote bound to this announce, build the event,
    /// and send it. This is the slow part (the quote round-trips to a TPM), and
    /// it takes owned data so it can run in a spawned task off the event loop.
    /// Fail-closed: if quoting fails, no announce is sent (a configured-but-
    /// unattested announce would be rejected by any peer that pins a policy).
    async fn run_announce_job(job: AnnounceJob) -> Result<()> {
        let timestamp = Timestamp::now().as_secs();
        let tpm_attestation = match &job.attestor {
            Some(attestor) => {
                let nonce = derive_announce_attestation_nonce(
                    &job.group_pubkey,
                    job.share_index,
                    job.keys.public_key().as_bytes(),
                    timestamp,
                );
                let evidence =
                    tokio::time::timeout(ANNOUNCE_QUOTE_TIMEOUT, attestor.request_quote(nonce))
                        .await
                        .map_err(|_| {
                            FrostNetError::Attestation("TPM quote service timed out".into())
                        })?
                        .map_err(|_| {
                            FrostNetError::Attestation("TPM quote service is unavailable".into())
                        })??;
                Some(evidence)
            }
            None => None,
        };

        let event = KfpEventBuilder::announcement(
            &job.keys,
            &job.group_pubkey,
            job.share_index,
            &job.signing_share,
            &job.verifying_share,
            Some(&job.name),
            timestamp,
            tpm_attestation,
            &job.rendezvous,
            job.member_proofs,
        )?;

        job.transport.send_event(&event).await?;

        info!(share_index = job.share_index, "Announced presence");
        Ok(())
    }

    /// Admitted members' proofs to relay, or none in a group too large for one
    /// announce to carry them.
    fn relayed_member_proofs(&self) -> Vec<MemberProof> {
        if usize::from(self.share.metadata.total_shares) > MAX_MEMBER_PROOFS {
            return Vec::new();
        }
        self.member_proofs.read().values().cloned().collect()
    }

    /// Send one announce, awaiting completion. Used at startup so a quote failure
    /// fails the node fast (fail-closed) before it begins serving.
    pub async fn announce(&self) -> Result<()> {
        Self::run_announce_job(self.announce_job()?).await
    }

    /// Send one announce in the background, returning immediately. Used for the
    /// periodic and reciprocal re-announces so a slow TPM quote cannot stall the
    /// event loop (and with it every other inbound protocol message).
    fn spawn_announce(&self) {
        // Single-flight: while one background announce is still running, skip
        // spawning another. Both call sites (the periodic tick and the inbound
        // reciprocal-announce path) run on the node's `run` task, so this lock is
        // uncontended; it exists for interior mutability and the shutdown abort.
        // Without this, a burst of new-peer discoveries (or a tick overlapping a
        // slow quote) would spawn concurrent TPM quotes, hold several signing-
        // share copies at once, and emit duplicate same-second announces.
        let mut slot = self.announce_task.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        match self.announce_job() {
            Ok(job) => {
                *slot = Some(tokio::spawn(async move {
                    if let Err(e) = Self::run_announce_job(job).await {
                        warn!(error = %e, "Background re-announce failed");
                    }
                }));
            }
            Err(e) => {
                *slot = None;
                warn!(error = %e, "Failed to prepare re-announce");
            }
        }
    }

    pub async fn run(&self) -> Result<()> {
        let mut shutdown_rx = self
            .shutdown_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| FrostNetError::Session("run() has already been started".into()))?;
        let mut approval_rx = self
            .approval_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| FrostNetError::Session("run() has already been started".into()))?;
        let mut notifications = self.transport.notifications();

        let since = Timestamp::now() - Duration::from_secs(300);

        // Strict relays reject filters without `authors` or `#p` (e.g.
        // relay.nsec.app), and kind:24242 is shared with Blossom and other FROST
        // groups, so every filter is scoped by `#p`. Announces are tagged with
        // every member's public rendezvous address, which is how they reach a
        // member before its transport key is known; everything else is tagged
        // with the recipient's transport key. Authors are checked in
        // `handle_event`, before anything is decrypted.
        let rendezvous = rendezvous_address(&self.group_pubkey, self.share.metadata.identifier)?;

        let group_filter = Filter::new()
            .kind(Kind::Custom(KFP_EVENT_KIND))
            .pubkey(rendezvous)
            .custom_tag(
                SingleLetterTag::lowercase(Alphabet::G),
                hex::encode(self.group_pubkey),
            )
            .since(since);

        let direct_filter = Filter::new()
            .kind(Kind::Custom(KFP_EVENT_KIND))
            .pubkey(self.keys.public_key())
            .since(since);

        self.transport.subscribe(group_filter.clone()).await?;

        self.transport.subscribe(direct_filter).await?;

        // Members still on KFP v1 announce under their v1 keys without a
        // rendezvous tag, so they would otherwise go unseen. Receiving their
        // announces only lets `handle_announce` report the version mismatch;
        // nothing from these keys is admitted.
        let own = self.share.metadata.identifier;
        let v1_authors = (1..=self.share.metadata.total_shares)
            .filter(|&i| i != own)
            .map(|i| kfp_v1_transport_pubkey(&self.group_pubkey, i))
            .collect::<Result<Vec<_>>>()?;
        if !v1_authors.is_empty() {
            let v1_filter = Filter::new()
                .kind(Kind::Custom(KFP_EVENT_KIND))
                .authors(v1_authors)
                .custom_tag(
                    SingleLetterTag::lowercase(Alphabet::G),
                    hex::encode(self.group_pubkey),
                )
                .since(since);
            if let Err(e) = self.transport.subscribe(v1_filter).await {
                warn!(error = %e, "Failed to watch for members still on protocol v1");
            }
        }

        // Coercion resistance: a duress beacon arrives as a NIP-59 gift wrap
        // authored by an EPHEMERAL key (not a fixed beacon key or group member), so
        // it cannot be filtered by author. Subscribe to gift wraps addressed to us
        // (`kind:1059`, `#p` = our pubkey), which look like ordinary private DMs on
        // the wire; `handle_gift_wrap` unwraps + re-verifies each against the pinned
        // beacon key, so this grants no trust. Only when a pin is configured (else
        // nothing would be actioned). Gift wraps use randomized past timestamps, so
        // no `.since()` , that would drop legitimately back-dated wraps.
        if self
            .duress_beacon_pins
            .as_ref()
            .is_some_and(|p| !p.is_empty())
        {
            let giftwrap_filter = Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(self.keys.public_key());
            self.transport.subscribe(giftwrap_filter).await?;
        }

        let fetch_filter = Filter::new()
            .kind(Kind::Custom(KFP_EVENT_KIND))
            .pubkey(rendezvous)
            .custom_tag(
                SingleLetterTag::lowercase(Alphabet::G),
                hex::encode(self.group_pubkey),
            )
            .since(since);

        match self
            .transport
            .fetch_events(fetch_filter, Duration::from_secs(5))
            .await
        {
            Ok(events) => {
                let group_hex = hex::encode(self.group_pubkey);
                let matching: Vec<_> = events
                    .into_iter()
                    .filter(|e| {
                        e.tags
                            .filter(TagKind::custom("g"))
                            .any(|t| t.content() == Some(&group_hex))
                    })
                    .collect();
                debug!(count = matching.len(), "Fetched historical events");
                for event in matching {
                    let _ = self.handle_event(&event).await;
                }
            }
            Err(e) => {
                warn!(error = %e, "Failed to fetch historical events");
            }
        }

        // A refused announce is retried by the periodic re-announce below; any
        // other failure, such as a TPM quote, stops the node (fail-closed).
        match self.announce().await {
            Err(FrostNetError::Transport(e)) => warn!(error = %e, "Initial announce failed"),
            other => other?,
        }

        // Re-announce often enough that an initiator with a short discovery
        // window reliably catches a periodic announce even if the immediate
        // reciprocal announce (see handle_announce) is missed. Must stay well
        // under the peer offline threshold so peers don't flap offline.
        let mut announce_interval = tokio::time::interval(crate::peer::peer_announce_interval());
        announce_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Reap expired sessions on roughly the signing round cadence so an
        // abandoned co-signer session (and its consumed single-use nonce) is
        // released promptly instead of lingering until lazy cleanup, which keeps
        // the session table and nonce pool from filling under a burst of
        // failovers where requesters abandon rounds after SIGNING_ROUND_TIMEOUT.
        let mut cleanup_interval = tokio::time::interval(SIGNING_ROUND_TIMEOUT);
        cleanup_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut replenish_interval = tokio::time::interval(Duration::from_secs(30));
        replenish_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    info!("Shutdown signal received");
                    break;
                }
                _ = announce_interval.tick() => {
                    // Spawn so a slow TPM quote cannot stall the select loop.
                    self.spawn_announce();
                }
                _ = replenish_interval.tick() => {
                    // Unconditional, because a draw is not a substitute. The
                    // gate inside `try_random_bytes` re-runs the real check only
                    // on a pid change or every few thousand generations, so a
                    // node under steady signing load, which is the one always
                    // holding a deficit, would go hours between actual checks.
                    // Probing here costs a handful of syscalls per interval.
                    self.probe_entropy_health();
                    // Skipped rather than attempted-and-refused once latched.
                    // The deficit can never close while signing is off, so
                    // calling in would log the same refusal every interval for
                    // the life of the process: the flood the alert itself is
                    // careful to avoid.
                    if !self.is_entropy_degraded() && self.nonce_pool.own_deficit() > 0 {
                        if let Err(e) = self.replenish_nonce_pool().await {
                            warn!(error = %e, "Failed to replenish nonce pool");
                        }
                    }
                }
                Some(outcome) = approval_rx.recv() => {
                    if let Err(e) = self.finish_approval(outcome).await {
                        warn!(error = %e, "Failed to finish an approved sign request");
                    }
                }
                _ = cleanup_interval.tick() => {
                    self.expire_pending_approvals();
                    self.sessions.write().cleanup_expired();
                    self.ecdh_sessions.write().cleanup_expired();
                    self.oprf_sessions.write().cleanup_expired();
                    self.enroll_sessions.write().cleanup_expired();
                    let expired = self.descriptor_sessions.write().cleanup_expired();
                    for (session_id, reason) in expired {
                        let _ = self.event_tx.send(KfpNodeEvent::DescriptorFailed {
                            session_id,
                            error: reason,
                        });
                    }
                    let expired_psbt = self.psbt_sessions.write().cleanup_expired();
                    for entry in expired_psbt {
                        if matches!(entry.kind, crate::psbt_session::ExpiredPsbtKind::Aborted) {
                            let _ = self.event_tx.send(KfpNodeEvent::PsbtAborted {
                                session_id: entry.session_id,
                                reason: entry.reason,
                            });
                        }
                    }
                    {
                        let now = Timestamp::now().as_secs();
                        let window = self.replay_window_secs + MAX_FUTURE_SKEW_SECS;
                        self.seen_xpub_announces.write().retain(|&(_, ts, _)| {
                            now.saturating_sub(window) <= ts
                        });
                        self.seen_nonce_commitments.write().retain(|_, ts| {
                            now.saturating_sub(window) <= *ts
                        });
                        self.seen_oprf_enrolls.write().retain(|_, ts| {
                            now.saturating_sub(window) <= *ts
                        });
                        self.seen_descriptor_migrates.write().retain(|_, ts| {
                            now.saturating_sub(window) <= *ts
                        });
                    }
                }
                notification = notifications.recv() => {
                    match notification {
                        Ok(RelayPoolNotification::Event { event, .. }) => {
                            if let Err(e) = self.handle_event(&event).await {
                                warn!(error = %e, "Failed to handle event");
                            }
                        }
                        Ok(RelayPoolNotification::Shutdown) => {
                            info!("Relay pool shutdown");
                            break;
                        }
                        Err(e) => {
                            error!(error = %e, "Notification error");
                        }
                        _ => {}
                    }
                }
            }
        }

        for (_, pending) in self.pending_approvals.write().drain() {
            pending.abort();
        }

        // Cancel any in-flight background re-announce and await it, so its
        // `Zeroizing` share copy is dropped and wiped before `run` returns.
        // abort() takes effect at the task's next await point (an announce already
        // mid-`send_event` may still reach the relay); awaiting the handle bounds
        // that to completion rather than leaving the task running past `run`.
        let handle = self
            .announce_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }

        Ok(())
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.try_send(());
        }
    }

    pub fn take_shutdown_handle(&mut self) -> Option<mpsc::Sender<()>> {
        self.shutdown_tx.take()
    }

    async fn handle_event(&self, event: &Event) -> Result<()> {
        if event.pubkey == self.keys.public_key() {
            return Ok(());
        }

        // A duress beacon arrives metadata-privately as a NIP-59 gift wrap
        // (kind:1059) authored by an ephemeral key, not as a KFP event, so it is
        // routed here before the KFP parse. `handle_gift_wrap` unwraps + re-verifies
        // it against the pinned beacon key.
        if event.kind == Kind::GiftWrap {
            return self.handle_gift_wrap(event).await;
        }

        let msg_type = KfpEventBuilder::get_message_type(event);
        debug!(msg_type = ?msg_type, from = %event.pubkey, "Received event");

        // Only an announced peer may send anything other than an announcement, and
        // that is decided BEFORE decrypting: a sender that has not announced costs
        // no ECDH or NIP-44 work. An announcement from an unknown sender is plaintext
        // and is admitted only by `handle_announce`.
        // Every request handler also binds its sender to an announced share index,
        // so no message type needs an exemption here.
        let trusted = self.peers.read().is_trusted_peer(&event.pubkey);
        if !trusted
            && (msg_type.as_deref() != Some("announce")
                || KfpEventBuilder::is_addressed_to(&self.keys, event))
        {
            debug!(from = %event.pubkey, "Rejecting message from a sender that has not announced");
            return Err(FrostNetError::UntrustedPeer(event.pubkey.to_string()));
        }

        let msg = match KfpEventBuilder::decrypt_message(&self.keys, event) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Failed to decrypt/parse message");
                return Ok(());
            }
        };

        // Defense in depth: `decrypt_message` already refuses non-announce
        // plaintext, so this only matters if that rule ever changes.
        if !trusted && !matches!(msg, KfpMessage::Announce(_)) {
            debug!(from = %event.pubkey, "Rejecting message from a sender that has not announced");
            return Err(FrostNetError::UntrustedPeer(event.pubkey.to_string()));
        }

        self.dispatch_kfp_message(event, msg).await
    }

    /// Dispatch a decrypted, gate-cleared KFP message to its per-type handler.
    async fn dispatch_kfp_message(&self, event: &Event, msg: KfpMessage) -> Result<()> {
        let sender = event.pubkey;
        match msg {
            KfpMessage::Announce(p) => self.handle_announce(sender, p).await,
            KfpMessage::SignRequest(p) => self.handle_sign_request(sender, p).await,
            KfpMessage::NonceCommitment(p) => self.handle_nonce_commitment(sender, p).await,
            KfpMessage::Commitment(p) => self.handle_commitment(sender, p).await,
            KfpMessage::SignatureShare(p) => self.handle_signature_share(sender, p).await,
            KfpMessage::SignatureComplete(p) => self.handle_signature_complete(sender, p).await,
            KfpMessage::SignApprovalPending(p) => self.handle_sign_approval_pending(sender, p),
            KfpMessage::EcdhRequest(p) => self.handle_ecdh_request(sender, p).await,
            KfpMessage::EcdhShare(p) => self.handle_ecdh_share(sender, p).await,
            KfpMessage::EcdhComplete(p) => self.handle_ecdh_complete(sender, p).await,
            KfpMessage::OprfEvalRequest(p) => self.handle_oprf_eval_request(sender, p).await,
            KfpMessage::OprfEvalShare(p) => self.handle_oprf_eval_share(sender, p).await,
            KfpMessage::OprfEnroll(p) => self.handle_oprf_enroll_if_addressed(event, p).await,
            KfpMessage::OprfEnrollAck(p) => self.handle_oprf_enroll_ack(sender, p).await,
            KfpMessage::RefreshRequest(_)
            | KfpMessage::RefreshRound1(_)
            | KfpMessage::RefreshRound2(_)
            | KfpMessage::RefreshComplete(_) => {
                if let Some(sid) = msg.session_id() {
                    warn!(session_id = %hex::encode(sid), "Distributed refresh not yet implemented");
                }
                Ok(())
            }
            KfpMessage::DescriptorPropose(p) => self.handle_descriptor_propose(sender, p).await,
            KfpMessage::DescriptorContribute(p) => {
                self.handle_descriptor_contribute(sender, p).await
            }
            KfpMessage::DescriptorFinalize(p) => self.handle_descriptor_finalize(sender, p).await,
            KfpMessage::DescriptorAck(p) => self.handle_descriptor_ack(sender, p).await,
            KfpMessage::DescriptorNack(p) => self.handle_descriptor_nack(sender, p).await,
            KfpMessage::DescriptorMigrate(p) => self.handle_descriptor_migrate(sender, p).await,
            KfpMessage::XpubAnnounce(p) => self.handle_xpub_announce(sender, p).await,
            // A real duress beacon arrives as a NIP-59 gift wrap (handled in
            // `handle_gift_wrap`), never as a top-level KFP event. A plaintext
            // top-level one is legacy/spoofed and only reaches here from a trusted
            // peer (the gate above); ignore it , beacons must be wrapped.
            KfpMessage::DuressBeacon(_) => Ok(()),
            KfpMessage::PsbtPropose(p) => self.handle_psbt_propose(sender, p).await,
            KfpMessage::PsbtSign(p) => self.handle_psbt_sign(sender, p).await,
            KfpMessage::PsbtFinalize(p) => self.handle_psbt_finalize(sender, p).await,
            KfpMessage::PsbtAbort(p) => self.handle_psbt_abort(sender, p).await,
            KfpMessage::Ping(p) => self.handle_ping(sender, p).await,
            KfpMessage::Pong(p) => self.handle_pong(sender, p).await,
            KfpMessage::Error(p) => {
                self.handle_peer_error(sender, p);
                Ok(())
            }
        }
    }

    /// OPRF enrollment shares must arrive NIP-44 encrypted and directly addressed
    /// to us. `decrypt_message` treats a non-addressed event's content as plaintext,
    /// so require our `p` tag here; an addressed event that reached this point was
    /// necessarily decrypted (a forged plaintext payload would have failed decryption).
    async fn handle_oprf_enroll_if_addressed(
        &self,
        event: &Event,
        payload: OprfEnrollPayload,
    ) -> Result<()> {
        let addressed_to_us = event.tags.filter(TagKind::p()).any(|t| {
            matches!(
                t.as_standardized(),
                Some(TagStandard::PublicKey { public_key, .. })
                    if public_key == &self.keys.public_key()
            )
        });
        if !addressed_to_us {
            debug!(from = %event.pubkey, "Rejecting OPRF enrollment: not directly addressed");
            return Ok(());
        }
        self.handle_oprf_enroll(event.pubkey, payload).await
    }

    /// Surface a session-scoped peer error so an in-flight `request_signature` fails
    /// fast instead of waiting for timeout.
    fn handle_peer_error(&self, sender: PublicKey, payload: ErrorPayload) {
        warn!(
            code = %payload.code,
            message = %payload.message,
            "Received error from peer"
        );
        // A session-scoped error from a participant means that peer
        // cannot continue the session (e.g. it no longer holds a
        // referenced pre-exchanged nonce). Surface it so an in-flight
        // `request_signature` fails fast instead of waiting for timeout.
        if let Some(session_id) = payload.session_id {
            // Resolve the offending peer's share index so the requester
            // can scope any pool cleanup to just that peer instead of
            // wiping every peer's pooled commitments.
            let offending_index = {
                let sessions = self.sessions.read();
                match sessions.get_session(&session_id) {
                    Some(session) => {
                        let peers = self.peers.read();
                        session.participants().iter().copied().find(|&idx| {
                            peers
                                .get_peer(idx)
                                .map(|p| p.pubkey == sender)
                                .unwrap_or(false)
                        })
                    }
                    None => None,
                }
            };
            // Recoverable pre-exchange misses (`stale_nonce` /
            // `incomplete_pre_exchange`) keep their fast-fail + pool-clear
            // handling in `request_signature`. Any other peer-reported
            // error is treated like an unresponsive peer there: the
            // offending index is excluded and the round fails over to
            // live co-signers instead of returning fatally, so a faulty
            // or malicious peer cannot reliably block signing. The index
            // is carried structurally; the human-readable string still
            // embeds it for logs and external consumers.
            // The peer's own words, without control characters, and without
            // parentheses so they can never forge the trailing "(peer N)" that
            // names who to blame.
            let clean = |text: &str| sanitize_reason(text).replace(['(', ')'], "");
            let (code, detail) = (clean(&payload.code), clean(&payload.message));
            let error = match offending_index {
                Some(idx) => {
                    format!("Peer reported error: {code}: {detail} (peer {idx})")
                }
                None => format!("Peer reported error: {code}: {detail}"),
            };
            let _ = self.event_tx.send(KfpNodeEvent::SigningFailed {
                session_id,
                error,
                code: payload.code.clone(),
                offending_index,
            });
        }
    }

    async fn handle_announce(&self, pubkey: PublicKey, payload: AnnouncePayload) -> Result<()> {
        if payload.group_pubkey != self.group_pubkey {
            return Ok(());
        }

        let now = Timestamp::now().as_secs();
        // `payload.timestamp` is attacker-controlled and this runs BEFORE verify_proof, so use
        // saturating arithmetic (as within_replay_window does for the same reason): an unchecked add
        // would wrap on a near-u64::MAX timestamp today and, under an `overflow-checks = true` release
        // build, panic -- a remote pre-auth DoS on the discovery/boot gate.
        if payload.timestamp.saturating_add(ANNOUNCE_MAX_AGE_SECS) < now {
            debug!(
                timestamp = payload.timestamp,
                now, "Rejecting stale announcement"
            );
            return Err(FrostNetError::Protocol(
                "Announcement timestamp too old".into(),
            ));
        }
        if payload.timestamp > now.saturating_add(ANNOUNCE_MAX_FUTURE_SECS) {
            debug!(
                timestamp = payload.timestamp,
                now, "Rejecting future-dated announcement"
            );
            return Err(FrostNetError::Protocol(
                "Announcement timestamp in future".into(),
            ));
        }

        let total_shares = self.share.metadata.total_shares;
        if payload.share_index == 0
            || payload.share_index > total_shares
            || payload.share_index == self.share.metadata.identifier
        {
            return Err(FrostNetError::UntrustedPeer(format!(
                "Announced share index {} is not another member of this {}-member group",
                payload.share_index, total_shares
            )));
        }
        if payload.version != KFP_VERSION {
            // Another version's proof cannot be checked here and v1 keys are
            // derivable from the group key, so the claim is unauthenticated: it
            // is a hint only. A v1 claim must come from that index's v1 key, and
            // each index is reported once to bound what a sender can make the
            // node emit.
            let plausible = payload.version != 1
                || kfp_v1_transport_pubkey(&self.group_pubkey, payload.share_index)
                    .is_ok_and(|v1| v1 == pubkey);
            if plausible
                && self
                    .version_mismatch_reported
                    .write()
                    .insert(payload.share_index)
            {
                let _ = self.event_tx.send(KfpNodeEvent::PeerVersionMismatch {
                    share_index: payload.share_index,
                    version: payload.version,
                });
            }
            return Err(FrostNetError::Protocol(format!(
                "Peer {} runs KFP v{}; every member of the group must run v{}",
                payload.share_index, payload.version, KFP_VERSION
            )));
        }

        crate::proof::verify_proof(
            &payload.verifying_share,
            &payload.proof_signature,
            &payload.group_pubkey,
            payload.share_index,
            pubkey.as_bytes(),
            payload.timestamp,
        )?;

        // Bind the announced verifying share to this group's canonical share for
        // the claimed index. `verify_proof` above only proves the announcer holds
        // the secret for whatever share it announced, not that the share is a real
        // member of THIS group; combined with this binding, only the real holder
        // of member index N is admitted as N. A share carrying only its own
        // verifying share (imported from an earlier export) can still derive every
        // canonical share in a 2-of-n group; with a higher threshold the node
        // learns the set from every member's announce first, admitting no one
        // until the whole set checks out against the group key.
        let mut held_back = Vec::new();
        let expected = {
            let pubkey_pkg = self.share.pubkey_package()?;
            let id =
                frost_secp256k1_tr::Identifier::try_from(payload.share_index).map_err(|e| {
                    FrostNetError::Protocol(format!(
                        "Invalid share index {}: {e}",
                        payload.share_index
                    ))
                })?;
            match pubkey_pkg.verifying_shares().get(&id) {
                Some(canonical) => canonical
                    .serialize()
                    .map_err(|e| {
                        FrostNetError::Crypto(format!(
                            "Failed to serialize canonical verifying share: {e}"
                        ))
                    })?
                    .as_slice()
                    .try_into()
                    .map_err(|_| {
                        FrostNetError::Crypto("Invalid canonical verifying share length".into())
                    })?,
                None if *self.share.key_package()?.min_signers() == 2 => {
                    derive_two_of_n_verifying_share(
                        &self.share.key_package()?,
                        payload.share_index,
                    )?
                }
                None => {
                    let (learned, replay, first_seen) =
                        self.learn_verifying_share(&pubkey, &payload)?;
                    held_back = replay;
                    match learned {
                        Some(bytes) => bytes,
                        None => {
                            // Members admit this node from its announce while it
                            // is still learning, so answer each new one now.
                            if first_seen {
                                self.spawn_announce();
                            }
                            return Err(FrostNetError::UntrustedPeer(format!(
                                "Peer {} waits until every member's verifying share is known",
                                payload.share_index
                            )));
                        }
                    }
                }
            }
        };
        if expected != payload.verifying_share {
            return Err(FrostNetError::UntrustedPeer(format!(
                "Announced verifying share for index {} does not match the group's canonical share",
                payload.share_index
            )));
        }

        // The attestation blobs sit outside `proof_signature`; their integrity rests on the
        // fail-closed admission below (AK pin plus nonce bound to the signed share_index/timestamp),
        // so unsigned or swapped evidence cannot be admitted.
        let attestation_status = self.verify_announce_attestation(&pubkey, &payload);

        // When the node requires attestation (any policy configured), admit a peer ONLY if its
        // attestation is `Verified`. This rejects `Failed`, `NotProvided`, and `NotConfigured`
        // alike, and is keyed on ALL configured policies (not just the Nitro `expected_pcrs`), so a
        // TPM-only node enforces admission and a peer cannot downgrade by presenting unappraisable
        // evidence of the wrong type.
        if self.require_attestation() && attestation_status != AttestationStatus::Verified {
            warn!(
                share_index = payload.share_index,
                status = ?attestation_status,
                "Rejecting peer: attestation not Verified (attestation required)"
            );
            return Err(FrostNetError::Attestation(format!(
                "Peer {} attestation not verified: {:?}",
                payload.share_index, attestation_status
            )));
        }

        self.member_proofs.write().insert(
            payload.share_index,
            MemberProof {
                share_index: payload.share_index,
                verifying_share: payload.verifying_share,
                transport_pubkey: *pubkey.as_bytes(),
                timestamp: payload.timestamp,
                proof_signature: payload.proof_signature,
            },
        );

        let mut peer = Peer::new(pubkey, payload.share_index)
            .with_capabilities(payload.capabilities)
            .with_verifying_share(payload.verifying_share);

        if let Some(name) = payload.name {
            peer = peer.with_name(&name);
        }

        peer = peer.with_attestation_status(attestation_status);

        let is_new_peer = self.peers.read().get_peer(payload.share_index).is_none();

        let name_clone = peer.name.clone();
        self.peers.write().add_peer(peer);

        info!(
            share_index = payload.share_index,
            name = ?name_clone,
            "Peer discovered with valid proof-of-share"
        );

        let _ = self.event_tx.send(KfpNodeEvent::PeerDiscovered {
            share_index: payload.share_index,
            name: name_clone,
        });

        if is_new_peer {
            // Reciprocate our own announcement so the new peer discovers us
            // right away, instead of waiting for our next periodic re-announce.
            // Without this, an initiator's short discovery window can miss an
            // already-online co-signer. Gated on `is_new_peer` so the exchange
            // terminates: once a peer knows us, our announce no longer looks
            // new to it and it won't reciprocate again. Spawned so a slow TPM
            // quote cannot stall this inbound-event handler.
            self.spawn_announce();

            // A newly discovered peer may have come online after we last
            // replenished (whose broadcast only carries freshly generated
            // commitments). Send it our current pool so it can instant-sign
            // with us right away.
            if self.can_send_to(&pubkey) {
                if let Err(e) = self.send_nonce_pool_to(&pubkey).await {
                    warn!(peer = %pubkey, error = %e, "Failed to send nonce pool to new peer");
                }
            }
        }

        // Announces held back while the verifying-share set was incomplete are
        // admitted now rather than at each member's next periodic announce.
        for (held_pubkey, held_payload) in held_back {
            if let Err(e) = Box::pin(self.handle_announce(held_pubkey, held_payload)).await {
                debug!(error = %e, "Held-back announce was not admitted");
            }
        }

        Ok(())
    }

    fn verify_announce_attestation(
        &self,
        author: &PublicKey,
        payload: &AnnouncePayload,
    ) -> AttestationStatus {
        // The node "requires attestation" if it has configured ANY attestation policy. In that
        // mode, evidence of a type we cannot appraise (the matching policy is absent) is a
        // DOWNGRADE attempt and is rejected as `Failed`, never silently treated as `NotConfigured`
        // (which would be more permissive than presenting no evidence at all). `NotConfigured` is
        // reserved for a node that enforces no attestation whatsoever.
        let has_policy = self.require_attestation();

        // A peer presents one evidence type. When TPM-quote evidence is present it takes
        // precedence over (shadows) the enclave `attestation` field; this is safe because the
        // announce is self-signed (proof_signature over share_index + timestamp), so a network
        // attacker cannot swap or inject the evidence without breaking that signature.
        if let Some(ev) = &payload.tpm_attestation {
            return match &self.tpm_attestation_policy {
                Some(pol) => appraise_tpm_quote(
                    payload.share_index,
                    ev,
                    pol,
                    // Bind the quote to THIS announce (share index, author and timestamp), not
                    // just the group, so a valid quote cannot be replayed into another announce.
                    &derive_announce_attestation_nonce(
                        &self.group_pubkey,
                        payload.share_index,
                        author.as_bytes(),
                        payload.timestamp,
                    ),
                ),
                None if has_policy => AttestationStatus::Failed(
                    "TPM quote evidence presented but this node has no TPM attestation policy"
                        .to_string(),
                ),
                None => AttestationStatus::NotConfigured,
            };
        }

        if let Some(att) = &payload.attestation {
            return match &self.expected_pcrs {
                Some(pcrs) => match verify_peer_attestation(att, pcrs, &self.group_pubkey) {
                    Ok(()) => AttestationStatus::Verified,
                    Err(e) => AttestationStatus::Failed(e.to_string()),
                },
                None if has_policy => AttestationStatus::Failed(
                    "Enclave attestation presented but this node has no expected PCRs".to_string(),
                ),
                None => AttestationStatus::NotConfigured,
            };
        }

        AttestationStatus::NotProvided
    }

    pub(crate) fn verify_peer_share_index(&self, from: PublicKey, share_index: u16) -> Result<()> {
        let peers = self.peers.read();
        let peer = peers.get_peer(share_index).ok_or_else(|| {
            FrostNetError::UntrustedPeer(format!("Share index {share_index} not announced"))
        })?;
        if peer.pubkey != from {
            return Err(FrostNetError::UntrustedPeer(format!(
                "Sender {from} doesn't match share index {share_index}"
            )));
        }
        Ok(())
    }

    async fn handle_ping(&self, from: PublicKey, payload: PingPayload) -> Result<()> {
        let event = KfpEventBuilder::pong(&self.keys, &from, payload.challenge)?;
        self.transport.send_event(&event).await?;

        self.peers.write().touch_by_pubkey(&from);

        Ok(())
    }

    async fn handle_pong(&self, from: PublicKey, _payload: PongPayload) -> Result<()> {
        self.peers.write().touch_pong_by_pubkey(&from);
        Ok(())
    }

    pub async fn health_check(&self, timeout: Duration) -> Result<HealthCheckResult> {
        if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(300) {
            return Err(FrostNetError::Session(format!(
                "Health check timeout must be between 1s and 300s, got {}s",
                timeout.as_secs()
            )));
        }
        let peers_snapshot: Vec<(u16, PublicKey, Option<std::time::Instant>)> = self
            .peers
            .read()
            .all_peers()
            .iter()
            .map(|p| (p.share_index, p.pubkey, p.last_pong))
            .collect();

        let responsive = self
            .ping_peers_snapshot(&peers_snapshot, timeout, None)
            .await?;
        let unresponsive: Vec<u16> = peers_snapshot
            .iter()
            .map(|(idx, _, _)| *idx)
            .filter(|idx| !responsive.contains(idx))
            .collect();

        let result = HealthCheckResult {
            responsive,
            unresponsive,
        };

        let _ = self.event_tx.send(KfpNodeEvent::HealthCheckComplete {
            group_pubkey: self.group_pubkey,
            responsive: result.responsive.clone(),
            unresponsive: result.unresponsive.clone(),
        });

        Ok(result)
    }

    pub async fn ping_peers(&self, timeout: Duration) -> Result<Vec<u16>> {
        let peers_snapshot: Vec<(u16, PublicKey, Option<std::time::Instant>)> = self
            .peers
            .read()
            .all_peers()
            .iter()
            .map(|p| (p.share_index, p.pubkey, p.last_pong))
            .collect();

        self.ping_peers_snapshot(&peers_snapshot, timeout, None)
            .await
    }

    async fn ping_peers_snapshot(
        &self,
        peers_snapshot: &[(u16, PublicKey, Option<std::time::Instant>)],
        timeout: Duration,
        early_exit_at: Option<usize>,
    ) -> Result<Vec<u16>> {
        if peers_snapshot.is_empty() {
            return Ok(Vec::new());
        }

        for (share_index, pubkey, _) in peers_snapshot {
            match KfpEventBuilder::ping(&self.keys, pubkey) {
                Ok(event) => {
                    if let Err(e) = self.transport.send_event(&event).await {
                        warn!(
                            peer = %pubkey,
                            share_index,
                            error = %e,
                            "Failed to send ping"
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        peer = %pubkey,
                        share_index,
                        error = %e,
                        "Failed to build ping event"
                    );
                }
            }
        }

        // A peer counts as responsive only when a *new* Pong arrived after this
        // snapshot was taken. Comparing `last_pong` against the captured baseline
        // (rather than generic `last_seen`) prevents a peer that merely
        // re-announced, without answering our ping, from being classified live,
        // which is exactly the partial-connectivity case the pre-round ping
        // targets. A peer with no prior pong (`None` baseline) is responsive once
        // it has any `last_pong`.
        let responsive = |snapshot: &[(u16, PublicKey, Option<std::time::Instant>)]| -> Vec<u16> {
            let peers = self.peers.read();
            snapshot
                .iter()
                .filter_map(|(share_index, _, baseline_pong)| {
                    peers
                        .get_peer(*share_index)
                        .filter(|p| match (p.last_pong, baseline_pong) {
                            (Some(current), Some(baseline)) => current > *baseline,
                            (Some(_), None) => true,
                            (None, _) => false,
                        })
                        .map(|_| *share_index)
                })
                .collect()
        };

        // Without an early-exit target, classify every peer after the full
        // timeout (health check). With one, poll and return as soon as that many
        // peers have ponged so the all-online path resolves in roughly one
        // round-trip instead of waiting out the whole timeout.
        let Some(target) = early_exit_at else {
            tokio::time::sleep(timeout).await;
            return Ok(responsive(peers_snapshot));
        };

        let deadline = std::time::Instant::now() + timeout;
        loop {
            let current = responsive(peers_snapshot);
            if current.len() >= target || std::time::Instant::now() >= deadline {
                return Ok(current);
            }
            tokio::time::sleep(LIVENESS_PING_POLL_INTERVAL).await;
        }
    }
}

/// The canonical verifying share of `index` in a 2-of-n group, computed from our
/// own share and the group verifying key. Shares lie on the line
/// `V(x) = Y + x*A` (`Y` the group key), so `A = (V(own) - Y) / own` and
/// `V(index) = Y + index*A`. This holds for dealer, DKG and refreshed output
/// alike: the taproot tweak and even-Y normalization apply to the group key and
/// every share together, and a refresh adds a zero-constant polynomial.
///
/// `V(own)` is computed from our signing share rather than read from the key
/// package: a refresh replaces the signing share but leaves the stored
/// `verifying_share` field at its old value.
fn derive_two_of_n_verifying_share(
    key_package: &frost_secp256k1_tr::keys::KeyPackage,
    index: u16,
) -> Result<[u8; 33]> {
    use frost_secp256k1_tr::keys::VerifyingShare;
    use k256::elliptic_curve::PrimeField;

    let own_index = key_package.identifier().serialize();
    let own_scalar = k256::Scalar::from_repr(k256::FieldBytes::clone_from_slice(&own_index));
    let own_scalar = Option::<k256::Scalar>::from(own_scalar)
        .ok_or_else(|| FrostNetError::Crypto("Invalid own identifier".into()))?;
    let own_inv = Option::<k256::Scalar>::from(own_scalar.invert())
        .ok_or_else(|| FrostNetError::Crypto("Share identifier has no inverse".into()))?;
    let own_share = VerifyingShare::from(*key_package.signing_share()).to_element();
    let group = key_package.verifying_key().to_element();
    let slope = (own_share - group) * own_inv;
    let expected = group + slope * k256::Scalar::from(u64::from(index));
    VerifyingShare::new(expected)
        .serialize()
        .map_err(|e| FrostNetError::Crypto(format!("Failed to serialize verifying share: {e}")))?
        .as_slice()
        .try_into()
        .map_err(|_| FrostNetError::Crypto("Invalid verifying share length".into()))
}

/// A share without the group's verifying shares learns them from the members'
/// announces, which needs room for several candidates per member; groups too
/// large for that cannot learn and need the share imported again.
fn require_learnable_verifying_shares(share: &SharePackage) -> Result<()> {
    let threshold = *share.key_package()?.min_signers();
    let known = share.pubkey_package()?.verifying_shares().len();
    let total = share.metadata.total_shares;
    if threshold > 2
        && known < usize::from(total)
        && learning::capacity(threshold, total) < learning::MIN_LEARNING_CAPACITY
    {
        return Err(FrostNetError::Protocol(
            "This share was imported without the group's verifying shares; import it again from a current export of the same share".into(),
        ));
    }
    Ok(())
}

/// Derives this member's transport keypair from its signing share, so only the
/// share holder can read traffic addressed to it or author traffic as it. A
/// refresh changes the share and with it the transport key; peers learn the new
/// key from the next announce, whose proof binds it.
fn derive_keys_from_share(share: &SharePackage) -> Result<Keys> {
    let signing_share = Zeroizing::new(share.key_package()?.signing_share().serialize());
    for counter in 0u8..=u8::MAX {
        let mut hasher = Sha256::new();
        hasher.update(b"keep-frost-transport-v2");
        hasher.update(signing_share.as_slice());
        hasher.update(share.metadata.group_pubkey);
        hasher.update(share.metadata.identifier.to_be_bytes());
        hasher.update([counter]);
        let derived = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
        if let Ok(secret_key) = SecretKey::from_slice(derived.as_slice()) {
            return Ok(Keys::new(secret_key));
        }
    }
    Err(FrostNetError::Crypto(
        "Failed to derive a transport key".into(),
    ))
}

/// A member's KFP v1 transport pubkey, derived from public group data. Used only
/// to map peer policies stored under KFP v1 to share indices and to notice
/// members that have not upgraded; the matching secret is public, so nothing may
/// sign, encrypt or authenticate with it.
fn kfp_v1_transport_pubkey(group_pubkey: &[u8; 32], identifier: u16) -> Result<PublicKey> {
    let mut hasher = Sha256::new();
    hasher.update(b"keep-frost-node-identity-v2");
    hasher.update(group_pubkey);
    hasher.update(identifier.to_be_bytes());
    let derived = Zeroizing::new(<[u8; 32]>::from(hasher.finalize()));
    let secret_key = SecretKey::from_slice(derived.as_slice())
        .map_err(|e| FrostNetError::Crypto(format!("Failed to derive v1 key: {e}")))?;
    Ok(Keys::new(secret_key).public_key())
}

/// Moves peer policies recorded under KFP v1, keyed by v1 transport keys, onto
/// share indices. Where an index already has a policy, each flag keeps the
/// stricter setting; an entry that is no member's v1 key is dropped. Returns
/// whether `config` changed.
pub fn migrate_kfp_v1_peer_policies(
    config: &mut keep_core::RelayConfig,
    total_shares: u16,
) -> Result<bool> {
    if config.kfp_v1_peer_policies.is_empty() {
        return Ok(false);
    }
    let mut by_key = HashMap::new();
    for i in 1..=total_shares {
        by_key.insert(
            kfp_v1_transport_pubkey(&config.group_pubkey, i)?.to_hex(),
            i,
        );
    }
    for entry in std::mem::take(&mut config.kfp_v1_peer_policies) {
        let Some(&share_index) = by_key.get(&entry.pubkey_hex.to_ascii_lowercase()) else {
            warn!(
                pubkey = %entry.pubkey_hex,
                "Dropping a KFP v1 peer policy that matches no member of the group"
            );
            continue;
        };
        match config
            .peer_policies
            .iter_mut()
            .find(|p| p.share_index == share_index)
        {
            Some(p) => {
                p.allow_send &= entry.allow_send;
                p.allow_receive &= entry.allow_receive;
            }
            None => config.peer_policies.push(keep_core::PeerPolicyEntry {
                share_index,
                allow_send: entry.allow_send,
                allow_receive: entry.allow_receive,
            }),
        }
    }
    Ok(true)
}

/// A member's rendezvous address: a public mailbox derived from public group
/// data, used only as a `#p` tag so announces reach members whose transport
/// keys are not yet known. It is hashed onto the curve, so nobody holds its
/// secret key; nothing is encrypted to it or signed with it.
pub(crate) fn rendezvous_address(group_pubkey: &[u8; 32], identifier: u16) -> Result<PublicKey> {
    for counter in 0u8..=u8::MAX {
        let mut hasher = Sha256::new();
        hasher.update(b"keep-frost-rendezvous-v2");
        hasher.update(group_pubkey);
        hasher.update(identifier.to_be_bytes());
        hasher.update([counter]);
        let x: [u8; 32] = hasher.finalize().into();
        if let Ok(xonly) = nostr_sdk::secp256k1::XOnlyPublicKey::from_slice(&x) {
            return Ok(PublicKey::from(xonly));
        }
    }
    Err(FrostNetError::Crypto(
        "Failed to derive a rendezvous address".into(),
    ))
}

fn derive_audit_hmac_key(keys: &Keys, group_pubkey: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let secret = Zeroizing::new(keys.secret_key().secret_bytes());
    let mut hasher = Sha256::new();
    hasher.update(b"keep-frost-audit-hmac-v1");
    hasher.update(secret.as_slice());
    hasher.update(group_pubkey);
    Zeroizing::new(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_relay::start_mock_relay;
    use keep_core::frost::{ThresholdConfig, TrustedDealer};

    #[tokio::test]
    async fn test_node_creation() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();

        let mock = start_mock_relay().await;
        let relay_url = mock.url().await.to_string();

        let config = ThresholdConfig::two_of_three();
        let dealer = TrustedDealer::new(config);
        let (mut shares, _) = dealer.generate("test").unwrap();

        let share = shares.remove(0);
        let result = KfpNode::new(share, vec![relay_url]).await;
        assert!(result.is_ok());

        let node = result.unwrap();
        assert_eq!(node.share_index(), 1);
    }

    #[tokio::test]
    async fn handle_announce_rejects_non_canonical_verifying_share() {
        use k256::schnorr::SigningKey;

        let node = duress_test_node().await;

        // A self-generated key. The announcer can prove it holds this key's
        // secret (passing verify_proof), but the key is NOT the group's canonical
        // share for the claimed member index, exactly the impersonation an
        // attacker who only knows the public group pubkey could attempt.
        let signing_key = SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let mut signing_share = [0u8; 32];
        signing_share.copy_from_slice(&signing_key.to_bytes());
        let mut verifying_share = [0u8; 33];
        verifying_share[0] = 0x02;
        verifying_share[1..33].copy_from_slice(&signing_key.verifying_key().to_bytes());

        let share_index = 2u16; // a real member index of the 2-of-3 group
        let timestamp = Timestamp::now().as_secs();
        let from = Keys::generate().public_key();
        let proof_signature = crate::proof::sign_proof(
            &signing_share,
            &node.group_pubkey,
            share_index,
            &verifying_share,
            from.as_bytes(),
            timestamp,
        )
        .unwrap();

        let payload = AnnouncePayload {
            version: KFP_VERSION,
            group_pubkey: node.group_pubkey,
            share_index,
            verifying_share,
            proof_signature,
            timestamp,
            capabilities: vec![],
            name: None,
            attestation: None,
            tpm_attestation: None,
            member_proofs: Vec::new(),
        };

        let result = node.handle_announce(from, payload).await;
        assert!(
            matches!(&result, Err(FrostNetError::UntrustedPeer(msg)) if msg.contains("does not match the group's canonical share")),
            "expected a canonical-share rejection, got {result:?}"
        );
    }

    fn dealer_shares(threshold: u16, total: u16) -> Vec<SharePackage> {
        let config = ThresholdConfig::new(threshold, total).unwrap();
        TrustedDealer::new(config)
            .generate("admission-test")
            .unwrap()
            .0
    }

    /// Shares from a full in-process software DKG, which applies the taproot
    /// tweak to the group key and every share.
    fn dkg_shares(threshold: u16, total: u16) -> Vec<SharePackage> {
        use keep_core::frost::dkg::SoftwareDkgSession;
        let mut sessions: Vec<SoftwareDkgSession> = (1..=total)
            .map(|idx| SoftwareDkgSession::init(threshold, total, idx).unwrap())
            .collect();
        let round1: Vec<_> = sessions.iter_mut().map(|s| s.round1().unwrap()).collect();
        for (i, session) in sessions.iter_mut().enumerate() {
            for (j, wire) in round1.iter().enumerate() {
                if i != j {
                    session.round1_peer(wire).unwrap();
                }
            }
        }
        let round2: Vec<Vec<_>> = sessions.iter_mut().map(|s| s.round2().unwrap()).collect();
        for wires in round2 {
            for (recipient, wire) in wires {
                sessions[usize::from(recipient - 1)]
                    .receive_share(&wire)
                    .unwrap();
            }
        }
        sessions
            .iter_mut()
            .map(|s| {
                let r = s.finalize().unwrap();
                let metadata = keep_core::frost::ShareMetadata::new(
                    r.our_index,
                    threshold,
                    total,
                    r.group_pubkey,
                    "admission-test".into(),
                );
                SharePackage::new(metadata, &r.key_package, &r.public_key_package).unwrap()
            })
            .collect()
    }

    /// The share as a bech32 import leaves it: only its own verifying share.
    fn single_entry(share: &SharePackage) -> SharePackage {
        let key_package = share.key_package().unwrap();
        let mut own = std::collections::BTreeMap::new();
        own.insert(*key_package.identifier(), *key_package.verifying_share());
        let reduced = frost_secp256k1_tr::keys::PublicKeyPackage::new(
            own,
            *key_package.verifying_key(),
            Some(*key_package.min_signers()),
        );
        SharePackage::new(share.metadata.clone(), &key_package, &reduced).unwrap()
    }

    /// A started-but-not-running node for the first share, plus the other
    /// members' shares so tests can announce as real members.
    async fn node_for(
        mut shares: Vec<SharePackage>,
        bech32_import: bool,
    ) -> (KfpNode, Vec<SharePackage>) {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mock = start_mock_relay().await;
        let relay_url = mock.url().await.to_string();
        let first = shares.remove(0);
        let ours = if bech32_import {
            single_entry(&first)
        } else {
            first
        };
        let node = KfpNode::new(ours, vec![relay_url]).await.unwrap();
        (node, shares)
    }

    async fn member_test_node(bech32_import: bool) -> (KfpNode, Vec<SharePackage>) {
        node_for(dealer_shares(2, 3), bech32_import).await
    }

    /// A member's secret and verifying share as a correct announce carries them:
    /// the verifying share is computed from the secret, since a refreshed key
    /// package still stores its old verifying share.
    fn share_secrets(share: &SharePackage) -> ([u8; 32], [u8; 33]) {
        let kp = share.key_package().unwrap();
        let secret: [u8; 32] = kp
            .signing_share()
            .serialize()
            .as_slice()
            .try_into()
            .unwrap();
        let verifying: [u8; 33] =
            frost_secp256k1_tr::keys::VerifyingShare::from(*kp.signing_share())
                .serialize()
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap();
        (secret, verifying)
    }

    fn random_share() -> ([u8; 32], [u8; 33]) {
        use k256::schnorr::SigningKey;
        let key = SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&key.to_bytes());
        let mut verifying = [0u8; 33];
        verifying[0] = 0x02;
        verifying[1..33].copy_from_slice(&key.verifying_key().to_bytes());
        (secret, verifying)
    }

    fn announce_payload(
        author: &PublicKey,
        group_pubkey: &[u8; 32],
        share_index: u16,
        (secret, verifying_share): ([u8; 32], [u8; 33]),
        version: u8,
    ) -> AnnouncePayload {
        let timestamp = Timestamp::now().as_secs();
        let proof_signature = crate::proof::sign_proof(
            &secret,
            group_pubkey,
            share_index,
            &verifying_share,
            author.as_bytes(),
            timestamp,
        )
        .unwrap();
        AnnouncePayload {
            version,
            group_pubkey: *group_pubkey,
            share_index,
            verifying_share,
            proof_signature,
            timestamp,
            capabilities: vec![],
            name: None,
            attestation: None,
            tpm_attestation: None,
            member_proofs: Vec::new(),
        }
    }

    #[tokio::test]
    async fn handle_announce_admits_canonical_member() {
        let (node, shares) = member_test_node(false).await;
        let from = Keys::generate().public_key();
        let payload = announce_payload(
            &from,
            &node.group_pubkey,
            2,
            share_secrets(&shares[0]),
            KFP_VERSION,
        );
        node.handle_announce(from, payload).await.unwrap();
        let peers = node.peers.read();
        let peer = peers.get_peer(2).expect("member 2 admitted");
        assert_eq!(peer.pubkey, from);
    }

    #[tokio::test]
    async fn handle_announce_rejects_index_outside_group() {
        let (node, _) = member_test_node(false).await;
        let from = Keys::generate().public_key();
        let payload = announce_payload(&from, &node.group_pubkey, 4, random_share(), KFP_VERSION);
        let result = node.handle_announce(from, payload).await;
        assert!(
            matches!(&result, Err(FrostNetError::UntrustedPeer(msg)) if msg.contains("is not another member")),
            "expected an out-of-group rejection, got {result:?}"
        );
        assert!(node.peers.read().get_peer(4).is_none());
    }

    #[tokio::test]
    async fn handle_announce_rejects_own_index() {
        let (node, _) = member_test_node(false).await;
        let from = Keys::generate().public_key();
        let own = share_secrets(&node.share);
        let payload = announce_payload(&from, &node.group_pubkey, 1, own, KFP_VERSION);
        let result = node.handle_announce(from, payload).await;
        assert!(
            matches!(&result, Err(FrostNetError::UntrustedPeer(msg)) if msg.contains("is not another member")),
            "expected our own index to be refused, got {result:?}"
        );
    }

    #[tokio::test]
    async fn handle_announce_rejects_other_protocol_version() {
        let (node, shares) = member_test_node(false).await;
        let from = Keys::generate().public_key();
        let payload = announce_payload(
            &from,
            &node.group_pubkey,
            2,
            share_secrets(&shares[0]),
            KFP_VERSION + 1,
        );
        let result = node.handle_announce(from, payload).await;
        assert!(
            matches!(&result, Err(FrostNetError::Protocol(msg)) if msg.contains("every member of the group must run")),
            "expected a version refusal, got {result:?}"
        );
        assert!(node.peers.read().get_peer(2).is_none());
    }

    fn refreshed(shares: Vec<SharePackage>) -> Vec<SharePackage> {
        keep_core::frost::refresh_shares(&shares).unwrap().0
    }

    #[test]
    fn two_of_n_verifying_shares_follow_from_one_share() {
        let sources = [
            dealer_shares(2, 3),
            dealer_shares(2, 5),
            dkg_shares(2, 3),
            dkg_shares(2, 5),
            refreshed(dealer_shares(2, 3)),
            refreshed(dkg_shares(2, 3)),
        ];
        for shares in sources {
            for holder in &shares {
                let full = holder.pubkey_package().unwrap();
                // As a bech32 import leaves it: for a refreshed share the stored
                // verifying share is stale, which the derivation must not use.
                let key_package = single_entry(holder).key_package().unwrap();
                for index in 1..=holder.metadata.total_shares {
                    let id = frost_secp256k1_tr::Identifier::try_from(index).unwrap();
                    let canonical: [u8; 33] = full.verifying_shares()[&id]
                        .serialize()
                        .unwrap()
                        .as_slice()
                        .try_into()
                        .unwrap();
                    let derived = derive_two_of_n_verifying_share(&key_package, index).unwrap();
                    assert_eq!(
                        derived, canonical,
                        "index {index} from holder {}",
                        holder.metadata.identifier
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn two_of_n_bech32_import_binds_every_index() {
        for shares in [
            dealer_shares(2, 3),
            dkg_shares(2, 3),
            refreshed(dealer_shares(2, 3)),
        ] {
            let (node, others) = node_for(shares, true).await;
            let forger = Keys::generate().public_key();
            let forged =
                announce_payload(&forger, &node.group_pubkey, 2, random_share(), KFP_VERSION);
            let result = node.handle_announce(forger, forged).await;
            assert!(
                matches!(&result, Err(FrostNetError::UntrustedPeer(msg)) if msg.contains("does not match the group's canonical share")),
                "expected a forged share to be refused, got {result:?}"
            );

            let from = Keys::generate().public_key();
            let real = announce_payload(
                &from,
                &node.group_pubkey,
                2,
                share_secrets(&others[0]),
                KFP_VERSION,
            );
            node.handle_announce(from, real).await.unwrap();
            assert_eq!(node.peers.read().get_peer(2).map(|p| p.pubkey), Some(from));
        }
    }

    #[tokio::test]
    async fn announcement_from_new_peer_passes_the_sender_gate() {
        let (node, others) = member_test_node(false).await;
        let (secret, verifying) = share_secrets(&others[0]);
        let peer_keys = Keys::generate();
        let event = KfpEventBuilder::announcement(
            &peer_keys,
            &node.group_pubkey,
            2,
            &secret,
            &verifying,
            None,
            Timestamp::now().as_secs(),
            None,
            &[],
            Vec::new(),
        )
        .unwrap();
        node.handle_event(&event).await.unwrap();
        assert_eq!(
            node.peers.read().get_peer(2).map(|p| p.pubkey),
            Some(peer_keys.public_key())
        );
    }

    #[tokio::test]
    async fn announce_addressed_to_us_from_unknown_sender_is_refused() {
        let (node, _) = member_test_node(false).await;
        let event = EventBuilder::new(Kind::Custom(KFP_EVENT_KIND), "not-ciphertext")
            .tag(Tag::public_key(node.keys.public_key()))
            .tag(Tag::custom(TagKind::custom("t"), ["announce"]))
            .sign_with_keys(&Keys::generate())
            .unwrap();
        let result = node.handle_event(&event).await;
        assert!(
            matches!(&result, Err(FrostNetError::UntrustedPeer(_))),
            "expected an encrypted announce from an unknown sender to be refused, got {result:?}"
        );
    }

    #[tokio::test]
    async fn unannounced_sender_is_refused_before_decrypting() {
        let (node, _) = member_test_node(false).await;
        let stranger = Keys::generate();
        // Not valid NIP-44 ciphertext: if the node tried to decrypt it, the
        // failure would be swallowed as Ok(()), so an error proves the sender
        // was refused first.
        let event = EventBuilder::new(Kind::Custom(KFP_EVENT_KIND), "not-ciphertext")
            .tag(Tag::public_key(node.keys.public_key()))
            .tag(Tag::custom(TagKind::custom("t"), ["sign_request"]))
            .sign_with_keys(&stranger)
            .unwrap();
        let result = node.handle_event(&event).await;
        assert!(
            matches!(&result, Err(FrostNetError::UntrustedPeer(_))),
            "expected the sender to be refused before decryption, got {result:?}"
        );
    }

    async fn duress_test_node() -> KfpNode {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mock = start_mock_relay().await;
        let relay_url = mock.url().await.to_string();
        let dealer = TrustedDealer::new(ThresholdConfig::two_of_three());
        let (mut shares, _) = dealer.generate("duress-test").unwrap();
        KfpNode::new(shares.remove(0), vec![relay_url])
            .await
            .unwrap()
    }

    /// Gift-wrap a duress beacon addressed to `node`'s transport key, as a coerced
    /// holder would broadcast it, so the test drives the real receive path.
    async fn wrap_for(node: &KfpNode, beacon: &Keys, group: &[u8; 32], nonce: &[u8; 32]) -> Event {
        KfpEventBuilder::duress_beacon(beacon, group, nonce, &node.keys.public_key())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn duress_beacon_freezes_only_for_pinned_signer_and_dedups() {
        let mut node = duress_test_node().await;
        let group = *node.group_pubkey();
        let beacon = Keys::generate();
        let wrong = Keys::generate();
        node.set_duress_beacon_pins(vec![beacon.public_key()]);

        // A beacon from an unpinned key does NOT freeze (receipt grants no trust).
        let ev_wrong = wrap_for(&node, &wrong, &group, &[1u8; 32]).await;
        node.handle_gift_wrap(&ev_wrong).await.unwrap();
        assert!(
            !node.is_duress_frozen(),
            "beacon from an unpinned key must not freeze"
        );

        // A beacon from the pinned key freezes and records its identity + nonce.
        let ev = wrap_for(&node, &beacon, &group, &[1u8; 32]).await;
        node.handle_gift_wrap(&ev).await.unwrap();
        assert!(node.is_duress_frozen(), "pinned beacon must freeze");
        let f = node.duress_freeze().unwrap();
        assert_eq!(f.beacon_pubkey, beacon.public_key());
        assert_eq!(f.nonce, [1u8; 32]);

        // A later valid beacon (fresh nonce) keeps the FIRST freeze (idempotent,
        // stable audit trail); re-handling the same event is a dedup no-op.
        let ev2 = wrap_for(&node, &beacon, &group, &[2u8; 32]).await;
        node.handle_gift_wrap(&ev2).await.unwrap();
        node.handle_gift_wrap(&ev).await.unwrap();
        assert_eq!(
            node.duress_freeze().unwrap().nonce,
            [1u8; 32],
            "freeze must remain the first beacon"
        );
    }

    #[tokio::test]
    async fn duress_persister_invoked_on_freeze() {
        let mut node = duress_test_node().await;
        let group = *node.group_pubkey();
        let beacon = Keys::generate();
        node.set_duress_beacon_pins(vec![beacon.public_key()]);
        let captured = Arc::new(RwLock::new(None));
        let sink = captured.clone();
        node.set_duress_persister(Arc::new(move |f: &DuressFreeze| {
            *sink.write() = Some(f.clone());
        }));

        let ev = wrap_for(&node, &beacon, &group, &[4u8; 32]).await;
        node.handle_gift_wrap(&ev).await.unwrap();

        let got = captured.read().clone().expect("persister must be invoked");
        assert_eq!(got.beacon_pubkey, beacon.public_key());
        assert_eq!(got.nonce, [4u8; 32]);
    }

    #[tokio::test]
    async fn restore_duress_freeze_starts_frozen() {
        let node = duress_test_node().await;
        assert!(!node.is_duress_frozen());
        let beacon = Keys::generate();
        node.restore_duress_freeze(DuressFreeze {
            beacon_pubkey: beacon.public_key(),
            nonce: [1u8; 32],
            created_at: 123,
        });
        assert!(node.is_duress_frozen(), "restore must fail closed (frozen)");
        assert_eq!(node.duress_freeze().unwrap().created_at, 123);
    }

    #[tokio::test]
    async fn duress_beacon_ignored_when_no_pin_configured() {
        let node = duress_test_node().await;
        let group = *node.group_pubkey();
        let beacon = Keys::generate();
        // No pin set: a well-formed beacon is ignored (not configured).
        let ev = wrap_for(&node, &beacon, &group, &[9u8; 32]).await;
        node.handle_gift_wrap(&ev).await.unwrap();
        assert!(!node.is_duress_frozen());
    }

    #[tokio::test]
    async fn duress_beacon_for_other_group_does_not_freeze() {
        let mut node = duress_test_node().await;
        let beacon = Keys::generate();
        node.set_duress_beacon_pins(vec![beacon.public_key()]);
        // Correct signer, WRONG group , verify_unwrapped_duress_beacon rejects the
        // group, so no freeze.
        let other_group = [7u8; 32];
        let ev = wrap_for(&node, &beacon, &other_group, &[3u8; 32]).await;
        node.handle_gift_wrap(&ev).await.unwrap();
        assert!(
            !node.is_duress_frozen(),
            "a beacon for a different group must not freeze this holder"
        );
    }

    #[tokio::test]
    async fn serve_hooks_oprf_auto_approve_opt_in() {
        let approving = ServeHooks {
            refuse_raw_sign: false,
            require_structured_payload: false,
            auto_approve_oprf_eval: true,
            key_path_spend: crate::KeySpendPolicy::default(),
            spend_window: crate::KeySpendWindow::daily(0),
        };
        assert!(approving.approve_oprf_eval(2, [0u8; 32]).await);

        let declining = ServeHooks {
            refuse_raw_sign: false,
            require_structured_payload: false,
            auto_approve_oprf_eval: false,
            key_path_spend: crate::KeySpendPolicy::default(),
            spend_window: crate::KeySpendWindow::daily(0),
        };
        assert!(!declining.approve_oprf_eval(2, [0u8; 32]).await);
    }

    #[test]
    fn serve_hooks_refuse_raw_sign_gates_pre_sign() {
        let hooks = ServeHooks {
            refuse_raw_sign: true,
            require_structured_payload: false,
            auto_approve_oprf_eval: false,
            key_path_spend: crate::KeySpendPolicy::default(),
            spend_window: crate::KeySpendWindow::daily(0),
        };

        let raw = raw_session();
        assert!(
            hooks.pre_sign(&raw).is_err(),
            "refuse_raw_sign must reject message_type=\"raw\""
        );

        let mut structured = raw_session();
        structured.message_type = "nostr-event".to_string();
        hooks
            .pre_sign(&structured)
            .expect("non-raw session must pass pre_sign");
    }

    fn descriptor_version(
        group: [u8; 32],
        external: &str,
        version: u32,
    ) -> keep_core::wallet::WalletDescriptor {
        keep_core::wallet::WalletDescriptor {
            group_pubkey: group,
            external_descriptor: external.to_string(),
            internal_descriptor: String::new(),
            network: "regtest".to_string(),
            created_at: 0,
            device_registrations: Vec::new(),
            policy_hash: [0u8; 32],
            version,
            previous_descriptor_hash: None,
            policy: None,
        }
    }

    #[test]
    fn external_for_resolves_superseded_version() {
        let group = [3u8; 32];
        let old = descriptor_version(group, "tr(old_external)", 1);
        let new = descriptor_version(group, "tr(new_external)", 2);
        let old_hash = old.canonical_hash();
        let new_hash = new.canonical_hash();
        assert_ne!(old_hash, new_hash);

        let rows = vec![old.clone(), new.clone()];
        let lookup = KeepDescriptorLookup::new(move || Some(rows.clone()));

        assert_eq!(
            lookup.external_for(&group, &old_hash).as_deref(),
            Some("tr(old_external)"),
            "migration sweep must resolve the superseded OLD descriptor across all versions",
        );
        assert_eq!(
            lookup.external_for(&group, &new_hash).as_deref(),
            Some("tr(new_external)"),
        );
        assert_eq!(lookup.latest_version_for(&group), Ok(Some(2)));
        assert!(lookup.find_by_hash(&group, &old_hash));
        assert!(lookup.find_by_hash(&group, &new_hash));
    }

    #[test]
    fn successor_for_returns_new_descriptor_keyed_on_old_hash() {
        // #414: responders need to re-derive the expected sweep destination
        // from the NEW descriptor whose `previous_descriptor_hash` is the
        // session's OLD descriptor hash. Confirm the lookup walks the
        // back-pointer chain correctly.
        let group = [7u8; 32];
        let old = descriptor_version(group, "tr(old_external)", 1);
        let old_hash = old.canonical_hash();

        let mut new = descriptor_version(group, "tr(new_external)", 2);
        new.previous_descriptor_hash = Some(old_hash);

        let rows = vec![old.clone(), new.clone()];
        let lookup = KeepDescriptorLookup::new(move || Some(rows.clone()));

        match lookup.successor_for(&group, &old_hash) {
            SuccessorLookup::Found {
                external_descriptor,
                ..
            } => assert_eq!(external_descriptor, "tr(new_external)"),
            other => panic!("expected Found, got {other:?}"),
        }
        // The NEW descriptor itself is the tip; there is no successor.
        let new_hash = new.canonical_hash();
        assert_eq!(
            lookup.successor_for(&group, &new_hash),
            SuccessorLookup::Tip
        );
        // Wrong group never matches.
        assert_eq!(
            lookup.successor_for(&[8u8; 32], &old_hash),
            SuccessorLookup::Tip,
            "successor lookup must be scoped to the queried group",
        );
    }

    #[test]
    fn successor_for_returns_tip_without_chain() {
        // The current-tip descriptor has no successor; responders signing
        // against the tip should NOT be subjected to the migration check.
        let group = [11u8; 32];
        let tip = descriptor_version(group, "tr(tip)", 1);
        let tip_hash = tip.canonical_hash();
        let rows = vec![tip.clone()];
        let lookup = KeepDescriptorLookup::new(move || Some(rows.clone()));
        assert_eq!(
            lookup.successor_for(&group, &tip_hash),
            SuccessorLookup::Tip
        );
    }

    #[test]
    fn successor_for_fails_closed_when_store_unavailable() {
        // A locked/poisoned vault must surface Unavailable so the responder
        // fails closed instead of silently skipping the destination check.
        let group = [12u8; 32];
        let hash = [3u8; 32];
        let lookup = KeepDescriptorLookup::new(move || None);
        assert_eq!(
            lookup.successor_for(&group, &hash),
            SuccessorLookup::Unavailable
        );
    }

    #[test]
    fn successor_for_picks_version_plus_one_when_multiple_back_point() {
        // Two descriptors back-point to the same OLD hash. The deterministic
        // session+1 successor is selected rather than relying on Vec order.
        let group = [13u8; 32];
        let old = descriptor_version(group, "tr(old)", 1);
        let old_hash = old.canonical_hash();

        let mut next = descriptor_version(group, "tr(next)", 2);
        next.previous_descriptor_hash = Some(old_hash);
        let mut stray = descriptor_version(group, "tr(stray)", 3);
        stray.previous_descriptor_hash = Some(old_hash);

        // stray listed first to prove order independence.
        let rows = vec![old.clone(), stray.clone(), next.clone()];
        let lookup = KeepDescriptorLookup::new(move || Some(rows.clone()));
        match lookup.successor_for(&group, &old_hash) {
            SuccessorLookup::Found {
                external_descriptor,
                ..
            } => assert_eq!(external_descriptor, "tr(next)"),
            other => panic!("expected Found(next), got {other:?}"),
        }
    }

    #[test]
    fn successor_for_ambiguous_when_no_single_version_plus_one() {
        // Two successors at the same version with no version+1 match is a
        // genuinely ambiguous lineage; fail closed.
        let group = [14u8; 32];
        let old = descriptor_version(group, "tr(old)", 1);
        let old_hash = old.canonical_hash();

        let mut a = descriptor_version(group, "tr(a)", 5);
        a.previous_descriptor_hash = Some(old_hash);
        let mut b = descriptor_version(group, "tr(b)", 6);
        b.previous_descriptor_hash = Some(old_hash);

        let rows = vec![old.clone(), a.clone(), b.clone()];
        let lookup = KeepDescriptorLookup::new(move || Some(rows.clone()));
        assert_eq!(
            lookup.successor_for(&group, &old_hash),
            SuccessorLookup::Ambiguous
        );
    }

    fn raw_session() -> SessionInfo {
        SessionInfo {
            session_id: [7u8; 32],
            message: vec![0u8; 32],
            threshold: 2,
            participants: vec![1, 2],
            requester: 1,
            message_type: "raw".to_string(),
            structured_payload: None,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        }
    }

    /// Build a nostr-event `SessionInfo` for hook tests: 32-byte digest,
    /// canonical label, with or without a structured payload.
    fn nostr_session(structured: Option<Vec<u8>>) -> SessionInfo {
        SessionInfo {
            session_id: [8u8; 32],
            message: vec![0u8; 32],
            threshold: 2,
            participants: vec![1, 2],
            requester: 1,
            message_type: crate::MSG_TYPE_NOSTR_EVENT.to_string(),
            structured_payload: structured,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        }
    }

    /// #529: `RequireStructuredPayloadHooks` refuses any request whose
    /// `structured_payload` is None, so a caller relabeling a raw digest as
    /// "nostr-event" without providing a body is rejected before the
    /// signing round begins.
    #[test]
    fn require_structured_payload_refuses_when_absent() {
        let session = nostr_session(None);
        let err = crate::RequireStructuredPayloadHooks
            .pre_sign(&session)
            .expect_err("absent structured payload must be refused");
        assert!(matches!(err, FrostNetError::PolicyViolation(_)));
    }

    /// #529: `RequireStructuredPayloadHooks` accepts requests whose
    /// structured payload is present; recompute-vs-digest matching is
    /// enforced by the built-in pre-sign check in the signing loop, not by
    /// this hook.
    #[test]
    fn require_structured_payload_accepts_when_present() {
        let session = nostr_session(Some(vec![1, 2, 3]));
        crate::RequireStructuredPayloadHooks
            .pre_sign(&session)
            .expect("presence-only check must accept when payload is attached");
    }

    /// #529: `RefuseRawAndRequireStructuredHooks` composes the two rules
    /// operators of hybrid groups need: `"raw"` labels are still refused,
    /// and every other label must attach a structured body.
    #[test]
    fn refuse_raw_and_require_structured_composes_both_rules() {
        let hooks = crate::RefuseRawAndRequireStructuredHooks;
        assert!(hooks.pre_sign(&raw_session()).is_err());
        assert!(hooks.pre_sign(&nostr_session(None)).is_err());
        hooks
            .pre_sign(&nostr_session(Some(vec![0u8; 4])))
            .expect("structured nostr-event is accepted");
    }

    #[test]
    fn refuse_raw_signature_hooks_rejects_raw_label() {
        let hooks = RefuseRawSignatureHooks;
        let session = raw_session();
        let err = hooks
            .pre_sign(&session)
            .expect_err("raw label must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("refuses message_type=\"raw\""),
            "error must explain why: {msg}"
        );
        assert!(msg.contains(&hex::encode(session.session_id)));
    }

    #[test]
    fn refuse_raw_signature_hooks_rejects_raw_label_variants() {
        // Case- and whitespace-insensitive: the honest raw paths emit lowercase
        // "raw", but a careless relabel like " RAW\n" must not slip through.
        let hooks = RefuseRawSignatureHooks;
        for label in ["RAW", "Raw", " raw", "raw\n", "\traw "] {
            let mut session = raw_session();
            session.message_type = label.to_string();
            assert!(
                hooks.pre_sign(&session).is_err(),
                "variant {label:?} must be refused"
            );
        }
    }

    #[test]
    fn refuse_raw_signature_hooks_accepts_other_labels() {
        let hooks = RefuseRawSignatureHooks;
        for label in ["nostr-event", "bitcoin-sighash", "psbt-input-0", ""] {
            let mut session = raw_session();
            session.message_type = label.to_string();
            hooks
                .pre_sign(&session)
                .unwrap_or_else(|e| panic!("label {label:?} must be allowed, got {e}"));
        }
    }

    #[test]
    fn noop_hooks_accepts_raw() {
        // NoOpHooks preserves the original behavior: no domain gating. Pin
        // this so callers know that switching from NoOpHooks to
        // RefuseRawSignatureHooks is the only behavioral change.
        let hooks = NoOpHooks;
        let session = raw_session();
        hooks.pre_sign(&session).unwrap();
    }

    #[tokio::test]
    async fn canonical_member_can_reannounce_under_a_new_key() {
        let (node, shares) = member_test_node(false).await;
        for _ in 0..2 {
            let from = Keys::generate().public_key();
            node.handle_announce(
                from,
                announce_payload(
                    &from,
                    &node.group_pubkey,
                    2,
                    share_secrets(&shares[0]),
                    KFP_VERSION,
                ),
            )
            .await
            .unwrap();
            assert_eq!(node.peers.read().get_peer(2).map(|p| p.pubkey), Some(from));
        }
    }

    #[tokio::test]
    async fn refreshed_member_announce_is_admitted() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mock = start_mock_relay().await;
        let relay_url = mock.url().await.to_string();
        let (shares, _) = TrustedDealer::new(ThresholdConfig::two_of_three())
            .generate("refresh-announce")
            .unwrap();
        let (mut refreshed, _) = keep_core::frost::refresh_shares(&shares).unwrap();
        let theirs = refreshed.remove(1);
        let ours = refreshed.remove(0);
        let us = KfpNode::new(ours, vec![relay_url.clone()]).await.unwrap();
        let them = KfpNode::new(theirs, vec![relay_url]).await.unwrap();

        let job = them.announce_job().unwrap();
        let timestamp = Timestamp::now().as_secs();
        let proof_signature = crate::proof::sign_proof(
            &job.signing_share,
            &job.group_pubkey,
            job.share_index,
            &job.verifying_share,
            job.keys.public_key().as_bytes(),
            timestamp,
        )
        .unwrap();
        let payload = AnnouncePayload {
            version: KFP_VERSION,
            group_pubkey: job.group_pubkey,
            share_index: job.share_index,
            verifying_share: job.verifying_share,
            proof_signature,
            timestamp,
            capabilities: vec![],
            name: None,
            attestation: None,
            tpm_attestation: None,
            member_proofs: Vec::new(),
        };
        us.handle_announce(them.keys.public_key(), payload)
            .await
            .expect("a refreshed member's announce must be admitted");
    }

    #[test]
    fn transport_key_depends_on_the_signing_share() {
        let a = dealer_shares(2, 3);
        let mut same_group_other_secret = dealer_shares(2, 3).remove(0);
        same_group_other_secret.metadata.group_pubkey = a[0].metadata.group_pubkey;

        let key = derive_keys_from_share(&a[0]).unwrap().public_key();
        assert_eq!(key, derive_keys_from_share(&a[0]).unwrap().public_key());
        assert_ne!(
            key,
            derive_keys_from_share(&same_group_other_secret)
                .unwrap()
                .public_key()
        );
        assert_ne!(key, derive_keys_from_share(&a[1]).unwrap().public_key());
        assert_ne!(
            key,
            rendezvous_address(&a[0].metadata.group_pubkey, a[0].metadata.identifier).unwrap()
        );
    }

    #[test]
    fn transport_key_changes_when_the_share_is_refreshed() {
        let shares = dealer_shares(2, 3);
        let fresh = keep_core::frost::refresh_shares(&shares).unwrap().0;
        assert_eq!(
            fresh[0].metadata.group_pubkey,
            shares[0].metadata.group_pubkey
        );
        assert_ne!(
            derive_keys_from_share(&shares[0]).unwrap().public_key(),
            derive_keys_from_share(&fresh[0]).unwrap().public_key()
        );
    }

    #[test]
    fn rendezvous_addresses_are_valid_and_distinct() {
        let group = [5u8; 32];
        let addresses: Vec<PublicKey> = (1..=50)
            .map(|i| rendezvous_address(&group, i).unwrap())
            .collect();
        for address in &addresses {
            address.xonly().expect("a point on the curve");
        }
        let unique: HashSet<_> = addresses.iter().collect();
        assert_eq!(unique.len(), addresses.len());
        assert_eq!(addresses[0], rendezvous_address(&group, 1).unwrap());
        assert_ne!(addresses[0], rendezvous_address(&[6u8; 32], 1).unwrap());
    }

    #[tokio::test]
    async fn announce_tags_every_other_member_rendezvous_address() {
        let (node, _) = member_test_node(false).await;
        let job = node.announce_job().unwrap();
        let event = KfpEventBuilder::announcement(
            &job.keys,
            &job.group_pubkey,
            job.share_index,
            &job.signing_share,
            &job.verifying_share,
            None,
            Timestamp::now().as_secs(),
            None,
            &job.rendezvous,
            Vec::new(),
        )
        .unwrap();
        let tagged: HashSet<PublicKey> = event.tags.public_keys().copied().collect();
        let expected: HashSet<PublicKey> = [2u16, 3]
            .iter()
            .map(|&i| rendezvous_address(&node.group_pubkey, i).unwrap())
            .collect();
        assert_eq!(tagged, expected);
        assert_eq!(event.pubkey, node.keys.public_key());
    }

    #[tokio::test]
    async fn announce_under_another_author_is_refused() {
        let (node, shares) = member_test_node(false).await;
        let signer = Keys::generate().public_key();
        let payload = announce_payload(
            &signer,
            &node.group_pubkey,
            2,
            share_secrets(&shares[0]),
            KFP_VERSION,
        );
        let other = Keys::generate().public_key();
        let result = node.handle_announce(other, payload.clone()).await;
        assert!(
            matches!(&result, Err(FrostNetError::Crypto(msg)) if msg.contains("Proof-of-share verification failed")),
            "expected the proof to fail for another author, got {result:?}"
        );
        assert!(node.peers.read().get_peer(2).is_none());

        node.handle_announce(signer, payload).await.unwrap();
        assert_eq!(
            node.peers.read().get_peer(2).map(|p| p.pubkey),
            Some(signer)
        );
    }

    #[tokio::test]
    async fn bound_peer_transport_keys_list_admitted_peers() {
        let (node, shares) = member_test_node(false).await;
        let from = Keys::generate().public_key();
        let payload = announce_payload(
            &from,
            &node.group_pubkey,
            3,
            share_secrets(&shares[1]),
            KFP_VERSION,
        );
        node.handle_announce(from, payload).await.unwrap();
        assert_eq!(node.bound_peer_transport_keys(), vec![(3, from)]);
    }

    #[tokio::test]
    async fn peer_policy_follows_the_share_index_across_key_changes() {
        let (node, _) = member_test_node(false).await;
        let before = Keys::generate().public_key();
        let after = Keys::generate().public_key();
        let stranger = Keys::generate().public_key();
        node.test_inject_peer(Peer::new(before, 2));
        node.set_peer_policy(PeerPolicy::new(2).allow_receive(false));
        assert!(!node.can_receive_from(&before));
        assert!(node.can_send_to(&before));

        node.test_inject_peer(Peer::new(after, 2));
        assert!(!node.can_receive_from(&after));
        assert!(node.can_receive_from(&stranger));

        node.remove_peer_policy(2);
        assert!(node.can_receive_from(&after));
    }

    #[test]
    fn kfp_v1_peer_policies_migrate_to_share_indices() {
        use keep_core::{KfpV1PeerPolicyEntry, PeerPolicyEntry, RelayConfig};

        let group = [4u8; 32];
        let v1 = |i| kfp_v1_transport_pubkey(&group, i).unwrap().to_hex();
        let entry = |pubkey_hex: String, allow_send| KfpV1PeerPolicyEntry {
            pubkey_hex,
            allow_send,
            allow_receive: true,
        };

        let mut config = RelayConfig::new(group);
        assert!(!migrate_kfp_v1_peer_policies(&mut config, 3).unwrap());

        config.peer_policies.push(PeerPolicyEntry {
            share_index: 3,
            allow_send: true,
            allow_receive: true,
        });
        config.kfp_v1_peer_policies = vec![
            entry(v1(2).to_ascii_uppercase(), false),
            entry(v1(3), false),
            entry(Keys::generate().public_key().to_hex(), false),
        ];
        assert!(migrate_kfp_v1_peer_policies(&mut config, 3).unwrap());
        assert!(config.kfp_v1_peer_policies.is_empty());

        let mut migrated: Vec<(u16, bool)> = config
            .peer_policies
            .iter()
            .map(|p| (p.share_index, p.allow_send))
            .collect();
        migrated.sort_unstable();
        assert_eq!(migrated, vec![(2, false), (3, false)]);
    }

    #[tokio::test]
    async fn share_without_the_verifying_set_starts_without_admitting_anyone() {
        let (node, others) = node_for(dealer_shares(3, 5), true).await;
        assert!(node.learned_verifying_shares().is_none());
        let from = Keys::generate().public_key();
        let payload = announce_payload(
            &from,
            &node.group_pubkey,
            2,
            share_secrets(&others[0]),
            KFP_VERSION,
        );
        let result = node.handle_announce(from, payload).await;
        assert!(
            matches!(&result, Err(FrostNetError::UntrustedPeer(msg)) if msg.contains("waits until every member")),
            "expected the peer to wait for the full set, got {result:?}"
        );
        assert!(node.bound_peer_transport_keys().is_empty());
    }

    #[tokio::test]
    async fn member_still_on_kfp_v1_is_reported() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mock = start_mock_relay().await;
        let relay_url = mock.url().await.to_string();
        let mut shares = dealer_shares(2, 3);
        let mut node = KfpNode::new(shares.remove(0), vec![relay_url.clone()])
            .await
            .unwrap();
        let group = node.group_pubkey;
        let mut rx = node.subscribe();
        let shutdown = node.take_shutdown_handle();
        let node = Arc::new(node);
        let handle = tokio::spawn({
            let node = node.clone();
            async move {
                let _ = node.run().await;
            }
        });

        let v1_keys = {
            let mut hasher = Sha256::new();
            hasher.update(b"keep-frost-node-identity-v2");
            hasher.update(group);
            hasher.update(2u16.to_be_bytes());
            Keys::new(SecretKey::from_slice(&<[u8; 32]>::from(hasher.finalize())).unwrap())
        };
        assert_eq!(
            v1_keys.public_key(),
            kfp_v1_transport_pubkey(&group, 2).unwrap()
        );
        let payload = AnnouncePayload {
            version: 1,
            group_pubkey: group,
            share_index: 2,
            verifying_share: share_secrets(&shares[0]).1,
            proof_signature: [0u8; 64],
            timestamp: Timestamp::now().as_secs(),
            capabilities: vec![],
            name: None,
            attestation: None,
            tpm_attestation: None,
            member_proofs: Vec::new(),
        };
        let event = EventBuilder::new(
            Kind::Custom(KFP_EVENT_KIND),
            KfpMessage::Announce(payload).to_json().unwrap(),
        )
        .tag(Tag::custom(TagKind::custom("g"), [hex::encode(group)]))
        .tag(Tag::custom(TagKind::custom("t"), ["announce"]))
        .sign_with_keys(&v1_keys)
        .unwrap();

        let reported = tokio::time::timeout(Duration::from_secs(20), async {
            let client = Client::new(Keys::generate());
            client.add_relay(&relay_url).await.unwrap();
            client.connect().await;
            loop {
                let _ = client.send_event(&event).await;
                let deadline = tokio::time::sleep(Duration::from_millis(500));
                tokio::pin!(deadline);
                loop {
                    tokio::select! {
                        ev = rx.recv() => {
                            if let Ok(KfpNodeEvent::PeerVersionMismatch { share_index, version }) = ev {
                                return (share_index, version);
                            }
                        }
                        _ = &mut deadline => break,
                    }
                }
            }
        })
        .await;

        if let Some(tx) = shutdown {
            let _ = tx.send(()).await;
        }
        let _ = handle.await;
        assert_eq!(reported.expect("the v1 member must be reported"), (2, 1));
        assert!(node.peers.read().get_peer(2).is_none());
    }

    #[tokio::test]
    async fn a_forged_share_never_completes_the_learned_set() {
        for shares in [dealer_shares(3, 5), dkg_shares(3, 5)] {
            let (node, others) = node_for(shares, true).await;
            let mut rx = node.subscribe();
            let members: Vec<PublicKey> = (0..4).map(|_| Keys::generate().public_key()).collect();
            for (i, member) in members.iter().enumerate().take(3) {
                let index = i as u16 + 2;
                let payload = announce_payload(
                    member,
                    &node.group_pubkey,
                    index,
                    share_secrets(&others[i]),
                    KFP_VERSION,
                );
                assert!(node.handle_announce(*member, payload).await.is_err());
            }
            let forger = Keys::generate().public_key();
            let forged =
                announce_payload(&forger, &node.group_pubkey, 5, random_share(), KFP_VERSION);
            assert!(node.handle_announce(forger, forged).await.is_err());
            assert!(node.learned_verifying_shares().is_none());
            assert!(node.bound_peer_transport_keys().is_empty());

            let real = announce_payload(
                &members[3],
                &node.group_pubkey,
                5,
                share_secrets(&others[3]),
                KFP_VERSION,
            );
            node.handle_announce(members[3], real).await.unwrap();
            assert!(node.learned_verifying_shares().is_some());
            let mut bound = node.bound_peer_transport_keys();
            bound.sort();
            let expected: Vec<(u16, PublicKey)> = (2..=5).zip(members.iter().copied()).collect();
            assert_eq!(bound, expected);
            assert!(matches!(
                rx.try_recv(),
                Ok(KfpNodeEvent::VerifyingSharesLearned { .. })
            ));
        }
    }

    #[tokio::test]
    async fn version_mismatch_reports_are_bounded() {
        let (node, others) = member_test_node(false).await;
        let mut rx = node.subscribe();
        let group = node.group_pubkey;
        let v1_two = kfp_v1_transport_pubkey(&group, 2).unwrap();
        let claim = |index: u16| {
            let mut payload =
                announce_payload(&v1_two, &group, index, share_secrets(&others[0]), 1);
            payload.version = 1;
            payload
        };

        let stranger = Keys::generate().public_key();
        assert!(node.handle_announce(stranger, claim(2)).await.is_err());
        assert!(node.handle_announce(v1_two, claim(1)).await.is_err());
        assert!(node.handle_announce(v1_two, claim(9)).await.is_err());
        assert!(rx.try_recv().is_err(), "nothing implausible is reported");

        for _ in 0..3 {
            assert!(node.handle_announce(v1_two, claim(2)).await.is_err());
        }
        assert!(matches!(
            rx.try_recv(),
            Ok(KfpNodeEvent::PeerVersionMismatch {
                share_index: 2,
                version: 1
            })
        ));
        assert!(rx.try_recv().is_err(), "each index is reported once");
    }

    #[tokio::test]
    async fn a_share_too_large_to_learn_its_set_refuses_to_start() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .ok();
        let mock = start_mock_relay().await;
        let relay_url = mock.url().await.to_string();
        let result = KfpNode::new(
            single_entry(&dealer_shares(8, 9)[0]),
            vec![relay_url.clone()],
        )
        .await;
        assert!(
            matches!(&result, Err(FrostNetError::Protocol(msg)) if msg.contains("import it again")),
            "expected a re-import refusal"
        );
        KfpNode::new(
            single_entry(&dealer_shares(7, 9)[0]),
            vec![relay_url.clone()],
        )
        .await
        .unwrap();
        KfpNode::new(dealer_shares(8, 9).remove(0), vec![relay_url])
            .await
            .unwrap();
    }

    #[cfg(feature = "testing")]
    #[test]
    fn share_wallet_chain_id_names_the_shares_own_chain_by_id() {
        let node_with = |chaincode: Option<[u8; 32]>| {
            let (mut shares, _) = TrustedDealer::new(ThresholdConfig::two_of_three())
                .generate("chain")
                .unwrap();
            let mut share = shares.remove(0);
            share.metadata.wallet_chaincode = chaincode;
            KfpNode::with_transport(
                share,
                crate::test_support::MemoryBus::new().transport() as Arc<dyn CosignTransport>,
                None,
                None,
            )
            .unwrap()
        };
        assert_eq!(node_with(None).share_wallet_chain_id(), None);
        assert_eq!(
            node_with(Some([0x42; 32])).share_wallet_chain_id(),
            Some(crate::wallet_chain_id(&[0x42; 32]))
        );
    }
}
