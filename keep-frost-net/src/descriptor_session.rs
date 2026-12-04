// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keep_bitcoin::recovery::{RecoveryConfig, RecoveryTier as BitcoinRecoveryTier, SpendingTier};
use keep_bitcoin::{xpub_to_x_only, DescriptorExport, Network};
use keep_core::frost_bip32::legacy_chaincode;
use nostr_sdk::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::error::{FrostNetError, Result};
use crate::protocol::{
    is_valid_fingerprint, is_valid_xpub, KeySlot, WalletPolicy, DESCRIPTOR_ACK_PHASE_TIMEOUT_SECS,
    DESCRIPTOR_CONTRIBUTION_TIMEOUT_SECS, DESCRIPTOR_FINALIZE_TIMEOUT_SECS,
    DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS, DESCRIPTOR_SESSION_TIMEOUT_SECS, MAX_FINGERPRINT_LENGTH,
    MAX_PARTICIPANTS, MAX_XPUB_LENGTH, VALID_NETWORKS,
};

const MAX_SESSIONS: usize = 64;
const REAP_GRACE_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedDescriptorSession {
    pub session_id: [u8; 32],
    pub group_pubkey: [u8; 32],
    pub policy: WalletPolicy,
    pub network: String,
    pub initiator: Option<String>,
    pub contributions: BTreeMap<u16, XpubContribution>,
    pub expected_contributors: HashSet<u16>,
    pub descriptor: Option<PersistedFinalizedDescriptor>,
    pub acks: HashSet<u16>,
    pub nacks: HashSet<u16>,
    pub expected_acks: HashSet<u16>,
    pub state: PersistedSessionState,
    pub created_at_unix: u64,
    pub contributions_complete_at_unix: Option<u64>,
    pub finalized_at_unix: Option<u64>,
    pub timeout_secs: u64,
    pub contribution_timeout_secs: u64,
    pub finalize_timeout_secs: u64,
    pub ack_phase_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PersistedSessionState {
    Proposed,
    Finalized,
    Complete,
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedFinalizedDescriptor {
    pub external: String,
    pub internal: String,
    pub policy_hash: [u8; 32],
}

pub trait DescriptorSessionStore: Send + Sync {
    fn save(&self, session: &PersistedDescriptorSession) -> Result<()>;
    fn load(&self, session_id: &[u8; 32]) -> Result<Option<PersistedDescriptorSession>>;
    fn load_all(&self, limit: usize) -> Result<Vec<PersistedDescriptorSession>>;
    fn delete(&self, session_id: &[u8; 32]) -> Result<()>;
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_session_timeout(timeout: Duration) -> Result<Duration> {
    let max = Duration::from_secs(DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS);
    if timeout.is_zero() {
        return Err(FrostNetError::Session(
            "Session timeout must be greater than zero".into(),
        ));
    }
    if timeout > max {
        return Err(FrostNetError::Session(format!(
            "Session timeout {}s exceeds maximum {}s",
            timeout.as_secs(),
            max.as_secs()
        )));
    }
    Ok(timeout)
}

fn clamp_session_timeout(secs: u64) -> Duration {
    Duration::from_secs(secs.clamp(1, DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS))
}

fn instant_to_unix(now: u64, instant: Instant) -> u64 {
    now.saturating_sub(instant.elapsed().as_secs())
}

fn discard_reason(session: &DescriptorSession, is_terminal: bool) -> Option<&'static str> {
    if is_terminal || session.is_expired() {
        return Some("terminal or expired");
    }
    if !VALID_NETWORKS.contains(&session.network.as_str()) {
        return Some("invalid network");
    }
    if session.expected_contributors.len() > MAX_PARTICIPANTS {
        return Some("too many contributors");
    }
    let has_invalid_contribution = session
        .contributions
        .values()
        .any(|c| !is_valid_xpub(&c.account_xpub) || !is_valid_fingerprint(&c.fingerprint));
    if has_invalid_contribution {
        return Some("invalid contribution data");
    }
    None
}

fn unix_to_instant(now: u64, ts: u64, field: &str) -> Result<Instant> {
    if ts > now.saturating_add(crate::protocol::MAX_FUTURE_SKEW_SECS) {
        return Err(FrostNetError::Session(format!(
            "persisted {field} is in the future ({ts} > {now})"
        )));
    }
    let elapsed = now.saturating_sub(ts);
    Instant::now()
        .checked_sub(Duration::from_secs(elapsed))
        .ok_or_else(|| {
            FrostNetError::Session(format!(
                "persisted {field} too far in the past ({elapsed}s)"
            ))
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorSessionState {
    Proposed,
    Finalized,
    Complete,
    Failed(String),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct XpubContribution {
    pub account_xpub: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct FinalizedDescriptor {
    pub external: String,
    pub internal: String,
    pub policy_hash: [u8; 32],
}

pub struct DescriptorSession {
    session_id: [u8; 32],
    group_pubkey: [u8; 32],
    policy: WalletPolicy,
    network: String,
    initiator: Option<PublicKey>,
    contributions: BTreeMap<u16, XpubContribution>,
    expected_contributors: HashSet<u16>,
    descriptor: Option<FinalizedDescriptor>,
    acks: HashSet<u16>,
    nacks: HashSet<u16>,
    expected_acks: HashSet<u16>,
    state: DescriptorSessionState,
    created_at: Instant,
    contributions_complete_at: Option<Instant>,
    finalized_at: Option<Instant>,
    timeout: Duration,
    contribution_timeout: Duration,
    finalize_timeout: Duration,
    ack_phase_timeout: Duration,
}

impl DescriptorSession {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        policy: WalletPolicy,
        network: String,
        expected_contributors: HashSet<u16>,
        expected_acks: HashSet<u16>,
        timeout: Duration,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            policy,
            network,
            initiator: None,
            contributions: BTreeMap::new(),
            expected_contributors,
            descriptor: None,
            acks: HashSet::new(),
            nacks: HashSet::new(),
            expected_acks,
            state: DescriptorSessionState::Proposed,
            created_at: Instant::now(),
            contributions_complete_at: None,
            finalized_at: None,
            timeout,
            contribution_timeout: Duration::from_secs(DESCRIPTOR_CONTRIBUTION_TIMEOUT_SECS),
            finalize_timeout: Duration::from_secs(DESCRIPTOR_FINALIZE_TIMEOUT_SECS),
            ack_phase_timeout: Duration::from_secs(DESCRIPTOR_ACK_PHASE_TIMEOUT_SECS),
        }
    }

    pub fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    pub fn group_pubkey(&self) -> &[u8; 32] {
        &self.group_pubkey
    }

    pub fn policy(&self) -> &WalletPolicy {
        &self.policy
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    pub fn initiator(&self) -> Option<&PublicKey> {
        self.initiator.as_ref()
    }

    pub fn set_initiator(&mut self, initiator: PublicKey) {
        if self.initiator.is_none() {
            self.initiator = Some(initiator);
        }
    }

    pub fn state(&self) -> &DescriptorSessionState {
        &self.state
    }

    pub fn add_contribution(
        &mut self,
        share_index: u16,
        xpub: String,
        fingerprint: String,
    ) -> Result<()> {
        if self.state != DescriptorSessionState::Proposed {
            return Err(FrostNetError::Session("Not accepting contributions".into()));
        }

        if !self.expected_contributors.contains(&share_index) {
            return Err(FrostNetError::Session(format!(
                "Share {share_index} not an expected contributor"
            )));
        }

        if self.contributions.contains_key(&share_index) {
            return Err(FrostNetError::Session("Duplicate contribution".into()));
        }

        if xpub.len() > MAX_XPUB_LENGTH {
            return Err(FrostNetError::Session("xpub exceeds maximum length".into()));
        }
        if fingerprint.len() != MAX_FINGERPRINT_LENGTH
            || !fingerprint.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(FrostNetError::Session(
                "fingerprint must be exactly 8 hex characters".into(),
            ));
        }
        let is_mainnet = self.network == "bitcoin";
        let valid_prefixes: &[&str] = if is_mainnet {
            &["xpub"]
        } else {
            &["tpub", "Vpub", "Upub"]
        };
        if !valid_prefixes.iter().any(|p| xpub.starts_with(p)) {
            return Err(FrostNetError::Session(format!(
                "xpub must start with one of {:?} for network '{}'",
                valid_prefixes, self.network
            )));
        }

        if self.contributions.values().any(|c| c.account_xpub == xpub) {
            return Err(FrostNetError::Session(
                "Duplicate xpub: another participant already contributed this key".into(),
            ));
        }

        self.contributions.insert(
            share_index,
            XpubContribution {
                account_xpub: xpub,
                fingerprint,
            },
        );

        if self.has_all_contributions() {
            self.contributions_complete_at = Some(Instant::now());
        }

        Ok(())
    }

    pub fn has_all_contributions(&self) -> bool {
        self.expected_contributors
            .iter()
            .all(|idx| self.contributions.contains_key(idx))
    }

    pub fn contributions(&self) -> &BTreeMap<u16, XpubContribution> {
        &self.contributions
    }

    /// Test-only: construct a session directly in `Complete` state with the
    /// supplied finalized descriptor. Skips the normal Proposed → contribute
    /// → Finalized → ACK protocol that the production coordination paths
    /// require; used by integration tests that need a `Complete` session as
    /// a precondition for downstream PSBT or sweep flows.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_completed(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        policy: WalletPolicy,
        network: String,
        descriptor: FinalizedDescriptor,
    ) -> Self {
        let mut s = Self::new(
            session_id,
            group_pubkey,
            policy,
            network,
            HashSet::new(),
            HashSet::new(),
            Duration::from_secs(DESCRIPTOR_SESSION_TIMEOUT_SECS),
        );
        s.descriptor = Some(descriptor);
        s.state = DescriptorSessionState::Complete;
        s.finalized_at = Some(Instant::now());
        s
    }

    pub fn set_finalized(&mut self, descriptor: FinalizedDescriptor) -> Result<()> {
        if self.state != DescriptorSessionState::Proposed {
            return Err(FrostNetError::Session(
                "Can only finalize from Proposed state".into(),
            ));
        }

        if !self.has_all_contributions() {
            let missing: Vec<u16> = self
                .expected_contributors
                .iter()
                .filter(|idx| !self.contributions.contains_key(idx))
                .copied()
                .collect();
            return Err(FrostNetError::Session(format!(
                "Missing contributions from share(s): {missing:?}"
            )));
        }

        self.descriptor = Some(descriptor);
        self.state = DescriptorSessionState::Finalized;
        self.finalized_at = Some(Instant::now());
        Ok(())
    }

    /// Returns `Ok(true)` when the ack was new, `Ok(false)` for duplicates.
    pub fn add_ack(
        &mut self,
        share_index: u16,
        descriptor_hash: [u8; 32],
        key_proof_psbt: &[u8],
    ) -> Result<bool> {
        if self.state != DescriptorSessionState::Finalized {
            return Err(FrostNetError::Session("Not accepting ACKs".into()));
        }

        if !self.expected_acks.contains(&share_index) {
            return Err(FrostNetError::Session(format!(
                "Share {share_index} not an expected ACK sender"
            )));
        }

        if self.acks.contains(&share_index) {
            return Ok(false);
        }

        let finalized = self
            .descriptor
            .as_ref()
            .ok_or_else(|| FrostNetError::Session("No finalized descriptor".into()))?;

        // Shared with `WalletDescriptor::canonical_hash` and every other
        // recompute site so the formula cannot drift; also rejects the invalid
        // version==0 case that the old inline copy silently hashed.
        let expected_hash = keep_core::wallet::canonical_descriptor_hash(
            &finalized.external,
            &finalized.internal,
            &finalized.policy_hash,
            self.policy.version,
        )
        .map_err(|e| FrostNetError::Session(format!("canonical descriptor hash: {e}")))?;

        if !bool::from(descriptor_hash.ct_eq(&expected_hash)) {
            return Err(FrostNetError::Session("Descriptor hash mismatch".into()));
        }

        let contrib = self.contributions.get(&share_index).ok_or_else(|| {
            FrostNetError::Session(format!("No xpub contribution for share {share_index}"))
        })?;
        let network = parse_network(&self.network)?;
        keep_bitcoin::verify_key_proof(
            &self.session_id,
            share_index,
            &contrib.account_xpub,
            key_proof_psbt,
            network,
        )
        .map_err(|e| FrostNetError::Session(format!("Key proof invalid: {e}")))?;

        self.acks.insert(share_index);

        if self.has_all_acks() {
            self.state = DescriptorSessionState::Complete;
        }

        Ok(true)
    }

    pub fn has_all_acks(&self) -> bool {
        self.expected_acks.iter().all(|idx| self.acks.contains(idx))
    }

    pub fn ack_count(&self) -> usize {
        self.acks.len()
    }

    pub fn expected_ack_count(&self) -> usize {
        self.expected_acks.len()
    }

    pub fn descriptor(&self) -> Option<&FinalizedDescriptor> {
        self.descriptor.as_ref()
    }

    pub fn is_complete(&self) -> bool {
        self.state == DescriptorSessionState::Complete
    }

    pub fn is_expired(&self) -> bool {
        self.expired_phase().is_some()
    }

    pub fn expired_phase(&self) -> Option<&'static str> {
        match self.state {
            DescriptorSessionState::Complete | DescriptorSessionState::Failed(_) => {
                if self.created_at.elapsed() > self.timeout + Duration::from_secs(REAP_GRACE_SECS) {
                    return Some("reap");
                }
                None
            }
            DescriptorSessionState::Proposed => {
                if self.created_at.elapsed() > self.timeout {
                    return Some("session");
                }
                if let Some(complete_at) = self.contributions_complete_at {
                    if complete_at.elapsed() > self.finalize_timeout {
                        return Some("finalize");
                    }
                } else if self.created_at.elapsed() > self.contribution_timeout {
                    return Some("contribution");
                }
                None
            }
            DescriptorSessionState::Finalized => {
                if self.created_at.elapsed() > self.timeout {
                    return Some("session");
                }
                let Some(fin_at) = self.finalized_at else {
                    return Some("session");
                };
                if fin_at.elapsed() > self.ack_phase_timeout {
                    return Some("ack");
                }
                None
            }
        }
    }

    pub fn is_participant(&self, share_index: u16) -> bool {
        self.expected_contributors.contains(&share_index)
            || self.expected_acks.contains(&share_index)
    }

    pub fn has_nacked(&self, share_index: u16) -> bool {
        self.nacks.contains(&share_index)
    }

    pub fn add_nack(&mut self, share_index: u16) {
        self.nacks.insert(share_index);
    }

    pub fn is_failed(&self) -> bool {
        matches!(self.state, DescriptorSessionState::Failed(_))
    }

    pub fn fail(&mut self, reason: String) {
        if !self.is_complete() && !self.is_failed() {
            self.state = DescriptorSessionState::Failed(reason);
        }
    }

    pub fn to_persisted(&self) -> PersistedDescriptorSession {
        let now = now_unix();
        let created_at_unix = instant_to_unix(now, self.created_at);
        let contributions_complete_at_unix = self
            .contributions_complete_at
            .map(|t| instant_to_unix(now, t));
        let finalized_at_unix = self.finalized_at.map(|t| instant_to_unix(now, t));

        let state = match &self.state {
            DescriptorSessionState::Proposed => PersistedSessionState::Proposed,
            DescriptorSessionState::Finalized => PersistedSessionState::Finalized,
            DescriptorSessionState::Complete => PersistedSessionState::Complete,
            DescriptorSessionState::Failed(r) => {
                let truncated = if r.len() > 512 {
                    let mut end = 512;
                    while !r.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!("{}...", &r[..end])
                } else {
                    r.clone()
                };
                PersistedSessionState::Failed(truncated)
            }
        };

        let descriptor = self
            .descriptor
            .as_ref()
            .map(|d| PersistedFinalizedDescriptor {
                external: d.external.clone(),
                internal: d.internal.clone(),
                policy_hash: d.policy_hash,
            });

        PersistedDescriptorSession {
            session_id: self.session_id,
            group_pubkey: self.group_pubkey,
            policy: self.policy.clone(),
            network: self.network.clone(),
            initiator: self.initiator.map(|pk| pk.to_hex()),
            contributions: self.contributions.clone(),
            expected_contributors: self.expected_contributors.clone(),
            descriptor,
            acks: self.acks.clone(),
            nacks: self.nacks.clone(),
            expected_acks: self.expected_acks.clone(),
            state,
            created_at_unix,
            contributions_complete_at_unix,
            finalized_at_unix,
            timeout_secs: self.timeout.as_secs(),
            contribution_timeout_secs: self.contribution_timeout.as_secs(),
            finalize_timeout_secs: self.finalize_timeout.as_secs(),
            ack_phase_timeout_secs: self.ack_phase_timeout.as_secs(),
        }
    }

    pub fn from_persisted(p: PersistedDescriptorSession) -> Result<Self> {
        let now = now_unix();

        let created_at = unix_to_instant(now, p.created_at_unix, "created_at")?;
        let contributions_complete_at = p
            .contributions_complete_at_unix
            .map(|ts| unix_to_instant(now, ts, "contributions_complete_at"))
            .transpose()?;
        let finalized_at = p
            .finalized_at_unix
            .map(|ts| unix_to_instant(now, ts, "finalized_at"))
            .transpose()?;

        let state = match p.state {
            PersistedSessionState::Proposed => DescriptorSessionState::Proposed,
            PersistedSessionState::Finalized => DescriptorSessionState::Finalized,
            PersistedSessionState::Complete => DescriptorSessionState::Complete,
            PersistedSessionState::Failed(r) => DescriptorSessionState::Failed(r),
        };

        let descriptor = p.descriptor.map(|d| FinalizedDescriptor {
            external: d.external,
            internal: d.internal,
            policy_hash: d.policy_hash,
        });

        let initiator = p
            .initiator
            .map(|hex| {
                PublicKey::from_hex(&hex)
                    .map_err(|e| FrostNetError::Session(format!("invalid initiator pubkey: {e}")))
            })
            .transpose()?;

        Ok(Self {
            session_id: p.session_id,
            group_pubkey: p.group_pubkey,
            policy: p.policy,
            network: p.network,
            initiator,
            contributions: p.contributions,
            expected_contributors: p.expected_contributors,
            descriptor,
            acks: p.acks,
            nacks: p.nacks,
            expected_acks: p.expected_acks,
            state,
            created_at,
            contributions_complete_at,
            finalized_at,
            timeout: clamp_session_timeout(p.timeout_secs),
            contribution_timeout: clamp_session_timeout(p.contribution_timeout_secs),
            finalize_timeout: clamp_session_timeout(p.finalize_timeout_secs),
            ack_phase_timeout: clamp_session_timeout(p.ack_phase_timeout_secs),
        })
    }
}

pub struct DescriptorSessionManager {
    sessions: HashMap<[u8; 32], DescriptorSession>,
    default_timeout: Duration,
    store: Option<Arc<dyn DescriptorSessionStore>>,
}

impl DescriptorSessionManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            default_timeout: Duration::from_secs(DESCRIPTOR_SESSION_TIMEOUT_SECS),
            store: None,
        }
    }

    pub fn with_timeout(timeout: Duration) -> Result<Self> {
        let validated = validate_session_timeout(timeout)?;
        Ok(Self {
            sessions: HashMap::new(),
            default_timeout: validated,
            store: None,
        })
    }

    pub fn set_store(&mut self, store: Arc<dyn DescriptorSessionStore>) {
        self.store = Some(store);
    }

    pub fn persist_session(&self, session_id: &[u8; 32]) {
        let Some(store) = &self.store else { return };
        let Some(session) = self.sessions.get(session_id) else {
            return;
        };
        let persisted = session.to_persisted();
        if let Err(e) = store.save(&persisted) {
            warn!(session_id = %hex::encode(session_id), "Failed to persist descriptor session: {e}");
        }
    }

    pub fn delete_persisted_session(&self, session_id: &[u8; 32]) {
        let Some(store) = &self.store else { return };
        if let Err(e) = store.delete(session_id) {
            warn!(session_id = %hex::encode(session_id), "Failed to delete persisted descriptor session: {e}");
        }
    }

    pub fn load_persisted_sessions(&mut self) -> Result<usize> {
        let Some(store) = &self.store else {
            return Ok(0);
        };
        let persisted = store.load_all(MAX_SESSIONS)?;
        let mut loaded = 0;
        for p in persisted {
            let sid = p.session_id;
            let is_terminal = matches!(
                p.state,
                PersistedSessionState::Complete | PersistedSessionState::Failed(_)
            );
            let session = match DescriptorSession::from_persisted(p) {
                Ok(s) => s,
                Err(e) => {
                    warn!(session_id = %hex::encode(sid), "Failed to restore persisted session: {e}");
                    let _ = store.delete(&sid);
                    continue;
                }
            };

            if let Some(reason) = discard_reason(&session, is_terminal) {
                warn!(session_id = %hex::encode(sid), "Discarding persisted session: {reason}");
                let _ = store.delete(&sid);
                continue;
            }

            if self.sessions.len() >= MAX_SESSIONS {
                warn!("Skipping persisted session, max sessions reached");
                break;
            }
            self.sessions.insert(sid, session);
            loaded += 1;
        }
        Ok(loaded)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Test-only: inject a fully-formed `DescriptorSession` directly into
    /// the manager, bypassing the coordination protocol. Used by integration
    /// tests that need a `Complete` session as a precondition for downstream
    /// PSBT/sweep coordination flows without re-running descriptor proposal,
    /// contribution, finalization, and ACK rounds.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testing"))]
    pub fn test_insert_session(&mut self, session: DescriptorSession) {
        let sid = *session.session_id();
        self.sessions.insert(sid, session);
    }

    pub fn create_session(
        &mut self,
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        policy: WalletPolicy,
        network: String,
        expected_contributors: HashSet<u16>,
        expected_acks: HashSet<u16>,
    ) -> Result<&mut DescriptorSession> {
        self.create_session_with_timeout(
            session_id,
            group_pubkey,
            policy,
            network,
            expected_contributors,
            expected_acks,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_session_with_timeout(
        &mut self,
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        policy: WalletPolicy,
        network: String,
        expected_contributors: HashSet<u16>,
        expected_acks: HashSet<u16>,
        timeout: Option<Duration>,
    ) -> Result<&mut DescriptorSession> {
        if let Some(existing) = self.sessions.get(&session_id) {
            if !existing.is_expired() {
                return Err(FrostNetError::Session(
                    "Descriptor session already active".into(),
                ));
            }
            self.remove_session(&session_id);
        }

        self.cleanup_expired();

        if self.sessions.len() >= MAX_SESSIONS {
            return Err(FrostNetError::Session(
                "Maximum number of descriptor sessions reached".into(),
            ));
        }

        let effective_timeout = timeout
            .map(validate_session_timeout)
            .transpose()?
            .unwrap_or(self.default_timeout);
        let session = DescriptorSession::new(
            session_id,
            group_pubkey,
            policy,
            network,
            expected_contributors,
            expected_acks,
            effective_timeout,
        );

        self.sessions.insert(session_id, session);
        Ok(self.sessions.get_mut(&session_id).unwrap())
    }

    pub fn get_session(&self, session_id: &[u8; 32]) -> Option<&DescriptorSession> {
        self.sessions.get(session_id).filter(|s| !s.is_expired())
    }

    pub fn iter_sessions(&self) -> impl Iterator<Item = (&[u8; 32], &DescriptorSession)> {
        self.sessions.iter().filter(|(_, s)| !s.is_expired())
    }

    pub fn get_session_mut(&mut self, session_id: &[u8; 32]) -> Option<&mut DescriptorSession> {
        self.sessions
            .get_mut(session_id)
            .filter(|s| !s.is_expired())
    }

    pub fn remove_session(&mut self, session_id: &[u8; 32]) {
        self.sessions.remove(session_id);
        self.delete_persisted_session(session_id);
    }

    pub fn cleanup_expired(&mut self) -> Vec<([u8; 32], String)> {
        let mut expired = Vec::new();
        self.sessions.retain(|id, session| {
            if let Some(phase) = session.expired_phase() {
                expired.push((*id, format!("timeout:{phase}")));
                false
            } else {
                true
            }
        });
        for (id, _) in &expired {
            self.delete_persisted_session(id);
        }
        expired
    }
}

impl Default for DescriptorSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

fn hash_policy(hasher: &mut Sha256, policy: &WalletPolicy) {
    // Only fold the policy version into the hash when it is greater than 1, so
    // v1 hashes remain bit-identical to records written before descriptor
    // versioning existed. v2+ uses a dedicated domain-separated suffix.
    // TODO: drop the conditional in vN+1 once all v1 records are migrated.
    if policy.version > 1 {
        hasher.update(b"keep/descriptor-policy/version");
        hasher.update(policy.version.to_le_bytes());
    }
    hasher.update((policy.recovery_tiers.len() as u32).to_le_bytes());
    for tier in &policy.recovery_tiers {
        hasher.update(tier.threshold.to_le_bytes());
        hasher.update(tier.timelock_months.to_le_bytes());
        hasher.update((tier.key_slots.len() as u32).to_le_bytes());
        for slot in &tier.key_slots {
            match slot {
                KeySlot::Participant { share_index } => {
                    hasher.update([0x01]);
                    hasher.update(share_index.to_le_bytes());
                }
                KeySlot::External { xpub, fingerprint } => {
                    hasher.update([0x02]);
                    hasher.update((xpub.len() as u32).to_le_bytes());
                    hasher.update(xpub.as_bytes());
                    hasher.update((fingerprint.len() as u32).to_le_bytes());
                    hasher.update(fingerprint.as_bytes());
                }
            }
        }
    }
}

pub fn participant_indices(policy: &WalletPolicy) -> HashSet<u16> {
    policy
        .recovery_tiers
        .iter()
        .flat_map(|t| t.key_slots.iter())
        .filter_map(|s| match s {
            KeySlot::Participant { share_index } => Some(*share_index),
            _ => None,
        })
        .collect()
}

pub fn derive_policy_hash(policy: &WalletPolicy) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"keep/descriptor-policy/v1");
    hash_policy(&mut hasher, policy);
    hasher.finalize().into()
}

/// Deserialize a persisted `WalletPolicy` and require its content hash
/// equals `expected_policy_hash`. A tampered policy could swap the
/// responder's resolved External slot xpub, so we fail closed.
pub fn load_verified_wallet_policy(
    policy_json: &serde_json::Value,
    expected_policy_hash: &[u8; 32],
) -> std::result::Result<WalletPolicy, String> {
    let policy: WalletPolicy = serde_json::from_value(policy_json.clone())
        .map_err(|e| format!("invalid persisted wallet policy: {e}"))?;
    if &derive_policy_hash(&policy) != expected_policy_hash {
        return Err(
            "persisted wallet policy hash does not match stored descriptor.policy_hash; refusing"
                .into(),
        );
    }
    Ok(policy)
}

/// Resolve the External `(xpub, fingerprint)` slot in `tier_index` whose
/// fingerprint matches `local_fp`. Errors if more than one External slot in
/// the tier shares the same fingerprint, since that makes responder
/// selection ambiguous.
pub fn find_local_external_xpub_in_tier(
    policy: &WalletPolicy,
    tier_index: u32,
    local_fp: &str,
) -> std::result::Result<String, String> {
    let tier = policy
        .recovery_tiers
        .get(tier_index as usize)
        .ok_or_else(|| format!("tier {tier_index} not present in persisted policy"))?;
    let mut found: Option<String> = None;
    for slot in &tier.key_slots {
        if let KeySlot::External { xpub, fingerprint } = slot {
            if fingerprint.eq_ignore_ascii_case(local_fp) {
                if found.is_some() {
                    return Err(format!(
                        "tier {tier_index} has more than one External slot with fingerprint {local_fp}; ambiguous responder"
                    ));
                }
                found = Some(xpub.clone());
            }
        }
    }
    found.ok_or_else(|| {
        format!("no External key slot with fingerprint {local_fp} found in tier {tier_index}")
    })
}

pub fn derive_descriptor_session_id(
    group_pubkey: &[u8; 32],
    policy: &WalletPolicy,
    created_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"keep/descriptor-session/v1");
    hasher.update(group_pubkey);
    hash_policy(&mut hasher, policy);
    hasher.update(created_at.to_le_bytes());
    hasher.finalize().into()
}

pub(crate) fn parse_network(network_str: &str) -> Result<Network> {
    Network::from_str(network_str)
        .map_err(|_| FrostNetError::Session(format!("unknown network: {network_str}")))
}

pub fn reconstruct_descriptor(
    group_pubkey: &[u8; 32],
    policy: &WalletPolicy,
    contributions: &BTreeMap<u16, XpubContribution>,
    network_str: &str,
) -> Result<(String, String)> {
    let network = parse_network(network_str)?;

    let config = if policy.recovery_tiers.is_empty() {
        None
    } else {
        let mut recovery_tiers = Vec::with_capacity(policy.recovery_tiers.len());
        for tier in &policy.recovery_tiers {
            let mut keys = Vec::with_capacity(tier.key_slots.len());
            for slot in &tier.key_slots {
                let xpub = match slot {
                    KeySlot::Participant { share_index } => {
                        let contrib = contributions.get(share_index).ok_or_else(|| {
                            FrostNetError::Session(format!(
                                "missing xpub contribution for share {share_index}"
                            ))
                        })?;
                        &contrib.account_xpub
                    }
                    KeySlot::External { xpub, .. } => xpub,
                };
                let x_only = xpub_to_x_only(xpub, network)
                    .map_err(|e| FrostNetError::Session(format!("xpub conversion failed: {e}")))?;
                keys.push(x_only);
            }
            recovery_tiers.push(BitcoinRecoveryTier {
                keys,
                threshold: tier.threshold,
                timelock_months: tier.timelock_months,
            });
        }
        Some(RecoveryConfig {
            primary: SpendingTier {
                keys: vec![*group_pubkey],
                threshold: 1,
            },
            recovery_tiers,
            network,
        })
    };

    let export = DescriptorExport::from_frost_wallet(
        group_pubkey,
        &legacy_chaincode(group_pubkey),
        config.as_ref(),
        network,
    )
    .map_err(|e| FrostNetError::Session(format!("descriptor construction failed: {e}")))?;
    let internal = export
        .internal_descriptor()
        .map_err(|e| FrostNetError::Session(format!("internal descriptor failed: {e}")))?;
    Ok((export.external_descriptor().to_string(), internal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{KeySlot, PolicyTier};

    #[test]
    fn test_initiator_stored() {
        let session = test_session();
        assert!(session.initiator().is_none());

        let mut session = test_session();
        let keys = nostr_sdk::Keys::generate();
        session.set_initiator(keys.public_key());
        assert_eq!(session.initiator(), Some(&keys.public_key()));
    }

    #[test]
    fn test_invalid_xpub_prefix_rejected() {
        let mut session = test_session();
        let result = session.add_contribution(1, "invalidprefix123".into(), "aabbccdd".into());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("xpub must start with"));
    }

    #[test]
    fn test_xpub_network_mismatch_rejected() {
        // signet session should reject xpub (mainnet) prefix
        let mut session = test_session(); // network = "signet"
        let result = session.add_contribution(1, "xpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("tpub"));
        assert!(err.contains("signet"));
    }

    #[test]
    fn test_session_manager_max_sessions() {
        let mut manager = DescriptorSessionManager::new();
        let policy = test_policy();

        for i in 0..MAX_SESSIONS {
            let mut id = [0u8; 32];
            id[0] = (i & 0xFF) as u8;
            id[1] = ((i >> 8) & 0xFF) as u8;
            manager
                .create_session(
                    id,
                    [2u8; 32],
                    policy.clone(),
                    "signet".into(),
                    [1, 2].into(),
                    [1, 2].into(),
                )
                .unwrap();
        }

        let result = manager.create_session(
            [0xFF; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            [1, 2].into(),
            [1, 2].into(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn reconstruct_descriptor_rejects_invalid_network() {
        let policy = WalletPolicy {
            recovery_tiers: vec![],
            version: 1,
        };
        let contributions = BTreeMap::new();
        let result = reconstruct_descriptor(&[2u8; 32], &policy, &contributions, "notanetwork");
        assert!(result.is_err());
    }

    #[test]
    fn reconstruct_descriptor_errors_on_missing_contribution() {
        // test_policy references participants 1/2/3 but no xpubs are supplied,
        // so reconstruction must fail on the first missing share rather than
        // silently dropping the recovery tier.
        let policy = test_policy();
        let contributions = BTreeMap::new();
        let result = reconstruct_descriptor(&[2u8; 32], &policy, &contributions, "signet");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("missing xpub contribution for share"),
            "unexpected error: {err}"
        );
    }

    /// Paths through `reconstruct_descriptor` not already covered by the
    /// invalid-network and missing-contribution tests above: a contribution that
    /// is present but unusable, an external key slot, and the tier-free wallet.
    mod reconstruct {
        use super::*;

        fn contribution(xpub: &str) -> XpubContribution {
            XpubContribution {
                account_xpub: xpub.into(),
                fingerprint: "aabbccdd".into(),
            }
        }

        fn one_participant_policy() -> WalletPolicy {
            WalletPolicy {
                recovery_tiers: vec![PolicyTier {
                    threshold: 1,
                    key_slots: vec![KeySlot::Participant { share_index: 1 }],
                    timelock_months: 6,
                }],
                version: 1,
            }
        }

        #[test]
        fn rejects_a_contribution_that_is_not_a_usable_xpub() {
            let mut contributions = BTreeMap::new();
            // Passes the session-level prefix check for a test network but is not
            // decodable, so it fails at conversion rather than at validation.
            contributions.insert(1u16, contribution("tpub1zzzzzzzzzzzzzzz"));

            let err = reconstruct_descriptor(
                &[1u8; 32],
                &one_participant_policy(),
                &contributions,
                "signet",
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("xpub conversion failed"),
                "expected a conversion failure, got: {err}"
            );
        }

        #[test]
        fn an_external_key_slot_does_not_need_a_contribution() {
            let policy = WalletPolicy {
                recovery_tiers: vec![PolicyTier {
                    threshold: 1,
                    key_slots: vec![KeySlot::External {
                        xpub: "tpub1zzzzzzzzzzzzzzz".into(),
                        fingerprint: "aabbccdd".into(),
                    }],
                    timelock_months: 6,
                }],
                version: 1,
            };

            // No contributions at all: an external slot carries its own key, so the
            // failure must come from the key itself, never from a lookup.
            let err = reconstruct_descriptor(&[1u8; 32], &policy, &BTreeMap::new(), "signet")
                .unwrap_err()
                .to_string();
            assert!(
                !err.contains("missing xpub contribution"),
                "external slots must not be looked up in contributions, got: {err}"
            );
        }

        #[test]
        fn a_policy_with_no_recovery_tiers_builds_a_descriptor_pair() {
            let policy = WalletPolicy {
                recovery_tiers: vec![],
                version: 1,
            };

            let (external, internal) =
                reconstruct_descriptor(&[1u8; 32], &policy, &BTreeMap::new(), "signet")
                    .expect("a key-path-only wallet should reconstruct");
            assert!(!external.is_empty() && !internal.is_empty());
            assert_ne!(
                external, internal,
                "receive and change descriptors must differ"
            );
        }
    }

    fn test_policy() -> WalletPolicy {
        WalletPolicy {
            recovery_tiers: vec![PolicyTier {
                threshold: 2,
                key_slots: vec![
                    KeySlot::Participant { share_index: 1 },
                    KeySlot::Participant { share_index: 2 },
                    KeySlot::Participant { share_index: 3 },
                ],
                timelock_months: 6,
            }],
            version: 1,
        }
    }

    fn test_session() -> DescriptorSession {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        DescriptorSession::new(
            [1u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        )
    }

    fn descriptor_hash(external: &str, internal: &str, policy_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update((external.len() as u64).to_le_bytes());
        hasher.update(external.as_bytes());
        hasher.update((internal.len() as u64).to_le_bytes());
        hasher.update(internal.as_bytes());
        hasher.update(policy_hash);
        hasher.finalize().into()
    }

    fn real_xpub(seed: u8) -> (String, String, [u8; 32]) {
        use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        let secret = [seed; 32];
        let master = Xpriv::new_master(bitcoin::Network::Signet, &secret).unwrap();
        let path = DerivationPath::from_str("m/86'/1'/0'").unwrap();
        let account = master.derive_priv(&secp, &path).unwrap();
        let xpub = Xpub::from_priv(&secp, &account);
        let fp = master.fingerprint(&secp);
        (xpub.to_string(), fp.to_string(), secret)
    }

    fn sign_proof(
        session_id: &[u8; 32],
        share_index: u16,
        xpub: &str,
        secret: &[u8; 32],
    ) -> Vec<u8> {
        let mut psbt = keep_bitcoin::build_key_proof_psbt(
            session_id,
            share_index,
            xpub,
            keep_bitcoin::Network::Signet,
        )
        .unwrap();
        keep_bitcoin::sign_key_proof(&mut psbt, secret, keep_bitcoin::Network::Signet).unwrap()
    }

    #[test]
    fn test_session_creation_and_state() {
        let session = test_session();
        assert_eq!(*session.state(), DescriptorSessionState::Proposed);
        assert_eq!(session.session_id(), &[1u8; 32]);
        assert_eq!(session.group_pubkey(), &[2u8; 32]);
        assert_eq!(session.network(), "signet");
        assert!(!session.is_complete());
        assert!(!session.is_expired());
        assert!(session.descriptor().is_none());
    }

    #[test]
    fn test_add_contribution_flow() {
        let mut session = test_session();

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();
        assert!(!session.has_all_contributions());

        session
            .add_contribution(2, "tpub2zzzzzzzzzzzzzzz".into(), "11223344".into())
            .unwrap();
        assert!(!session.has_all_contributions());

        session
            .add_contribution(3, "tpub3zzzzzzzzzzzzzzz".into(), "55667788".into())
            .unwrap();
        assert!(session.has_all_contributions());

        assert_eq!(session.contributions().len(), 3);
    }

    #[test]
    fn test_duplicate_contribution_rejected() {
        let mut session = test_session();

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();

        let result = session.add_contribution(1, "tpub1dupzzzzzzzzzzzz".into(), "aabbccdd".into());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Duplicate"));
    }

    #[test]
    fn test_unexpected_contributor_rejected() {
        let mut session = test_session();

        let result = session.add_contribution(99, "tpub99zzzzzzzzzzzzzz".into(), "deadbeef".into());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("not an expected contributor"));
    }

    #[test]
    fn test_finalization() {
        let mut session = test_session();

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();
        session
            .add_contribution(2, "tpub2zzzzzzzzzzzzzzz".into(), "11223344".into())
            .unwrap();
        session
            .add_contribution(3, "tpub3zzzzzzzzzzzzzzz".into(), "55667788".into())
            .unwrap();

        let finalized = FinalizedDescriptor {
            external: "tr(frost_key,{pk(xpub1),pk(xpub2)})".into(),
            internal: "tr(frost_key,{pk(xpub1),pk(xpub2)})/1".into(),
            policy_hash: [0xAA; 32],
        };

        session.set_finalized(finalized).unwrap();
        assert_eq!(*session.state(), DescriptorSessionState::Finalized);
        assert!(session.descriptor().is_some());

        let desc = session.descriptor().unwrap();
        assert!(desc.external.contains("frost_key"));
    }

    #[test]
    fn test_finalization_wrong_state() {
        let mut session = test_session();
        session.fail("test failure".into());

        let finalized = FinalizedDescriptor {
            external: "tr(...)".into(),
            internal: "tr(...)/1".into(),
            policy_hash: [0; 32],
        };

        let result = session.set_finalized(finalized);
        assert!(result.is_err());
    }

    #[test]
    fn test_ack_flow_and_completion() {
        let mut session = test_session();
        let session_id = *session.session_id();

        let (xpub1, fp1, secret1) = real_xpub(41);
        let (xpub2, fp2, secret2) = real_xpub(42);
        let (xpub3, fp3, secret3) = real_xpub(43);

        session.add_contribution(1, xpub1.clone(), fp1).unwrap();
        session.add_contribution(2, xpub2.clone(), fp2).unwrap();
        session.add_contribution(3, xpub3.clone(), fp3).unwrap();

        let external = "tr(frost_key,{pk(xpub1),pk(xpub2)})";
        let internal = "tr(frost_key,{pk(xpub1),pk(xpub2)})/1";
        let policy_hash = [0xAA; 32];
        let finalized = FinalizedDescriptor {
            external: external.into(),
            internal: internal.into(),
            policy_hash,
        };
        session.set_finalized(finalized).unwrap();

        let hash = descriptor_hash(external, internal, &policy_hash);

        let proof1 = sign_proof(&session_id, 1, &xpub1, &secret1);
        let proof2 = sign_proof(&session_id, 2, &xpub2, &secret2);
        let proof3 = sign_proof(&session_id, 3, &xpub3, &secret3);

        session.add_ack(1, hash, &proof1).unwrap();
        assert!(!session.is_complete());

        session.add_ack(2, hash, &proof2).unwrap();
        assert!(!session.is_complete());

        session.add_ack(3, hash, &proof3).unwrap();
        assert!(session.is_complete());
        assert_eq!(*session.state(), DescriptorSessionState::Complete);
    }

    #[test]
    fn test_ack_wrong_hash() {
        let mut session = test_session();
        let session_id = *session.session_id();

        let (xpub1, fp1, secret1) = real_xpub(41);
        let (xpub2, fp2, _) = real_xpub(42);
        let (xpub3, fp3, _) = real_xpub(43);

        session.add_contribution(1, xpub1.clone(), fp1).unwrap();
        session.add_contribution(2, xpub2, fp2).unwrap();
        session.add_contribution(3, xpub3, fp3).unwrap();

        let finalized = FinalizedDescriptor {
            external: "tr(frost_key)".into(),
            internal: "tr(frost_key)/1".into(),
            policy_hash: [0; 32],
        };
        session.set_finalized(finalized).unwrap();

        let proof1 = sign_proof(&session_id, 1, &xpub1, &secret1);
        let wrong_hash = [0xFF; 32];
        let result = session.add_ack(1, wrong_hash, &proof1);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("hash mismatch"));
    }

    #[test]
    fn test_ack_wrong_state() {
        let mut session = test_session();

        let result = session.add_ack(1, [0; 32], &[]);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Not accepting ACKs"));
    }

    #[test]
    fn test_expiration() {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2].into();
        let acks: HashSet<u16> = [1, 2].into();
        let session = DescriptorSession::new(
            [1u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_millis(1),
        );

        std::thread::sleep(Duration::from_millis(10));
        assert!(session.is_expired());
    }

    #[test]
    fn test_contribution_rejected_after_finalized() {
        let mut session = test_session();

        session
            .add_contribution(1, "tpub1".into(), "aabb0011".into())
            .unwrap();
        session
            .add_contribution(2, "tpub2".into(), "bbcc2233".into())
            .unwrap();
        session
            .add_contribution(3, "tpub3".into(), "ccdd4455".into())
            .unwrap();

        let finalized = FinalizedDescriptor {
            external: "tr(...)".into(),
            internal: "tr(...)/1".into(),
            policy_hash: [0; 32],
        };
        session.set_finalized(finalized).unwrap();

        let result = session.add_contribution(1, "tpub1newzzzzzzzzzzzzz".into(), "aabb0011".into());
        assert!(result.is_err());
    }

    #[test]
    fn test_fail_transition() {
        let mut session = test_session();
        session.fail("validation error".into());
        assert_eq!(
            *session.state(),
            DescriptorSessionState::Failed("validation error".into())
        );
    }

    #[test]
    fn test_session_manager_create_and_get() {
        let mut manager = DescriptorSessionManager::new();
        let policy = test_policy();

        manager
            .create_session(
                [1u8; 32],
                [2u8; 32],
                policy,
                "signet".into(),
                [1, 2, 3].into(),
                [1, 2, 3].into(),
            )
            .unwrap();

        assert!(manager.get_session(&[1u8; 32]).is_some());
        assert!(manager.get_session(&[99u8; 32]).is_none());
    }

    #[test]
    fn test_session_manager_duplicate_rejected() {
        let mut manager = DescriptorSessionManager::new();
        let policy = test_policy();

        manager
            .create_session(
                [1u8; 32],
                [2u8; 32],
                policy.clone(),
                "signet".into(),
                [1, 2].into(),
                [1, 2].into(),
            )
            .unwrap();

        let result = manager.create_session(
            [1u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            [1, 2].into(),
            [1, 2].into(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_session_manager_remove() {
        let mut manager = DescriptorSessionManager::new();
        let policy = test_policy();

        manager
            .create_session(
                [1u8; 32],
                [2u8; 32],
                policy,
                "signet".into(),
                [1, 2].into(),
                [1, 2].into(),
            )
            .unwrap();

        manager.remove_session(&[1u8; 32]);
        assert!(manager.get_session(&[1u8; 32]).is_none());
    }

    #[test]
    fn test_session_manager_cleanup_expired() {
        let mut manager = DescriptorSessionManager::with_timeout(Duration::from_millis(1)).unwrap();
        let policy = test_policy();

        manager
            .create_session(
                [1u8; 32],
                [2u8; 32],
                policy,
                "signet".into(),
                [1, 2].into(),
                [1, 2].into(),
            )
            .unwrap();

        std::thread::sleep(Duration::from_millis(10));
        let expired = manager.cleanup_expired();
        assert!(!expired.is_empty());
        assert!(manager.get_session(&[1u8; 32]).is_none());
    }

    #[test]
    fn test_derive_descriptor_session_id_deterministic() {
        let group_pubkey = [1u8; 32];
        let policy = test_policy();
        let created_at = 1234567890u64;

        let id1 = derive_descriptor_session_id(&group_pubkey, &policy, created_at);
        let id2 = derive_descriptor_session_id(&group_pubkey, &policy, created_at);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_derive_descriptor_session_id_different_params() {
        let group_pubkey = [1u8; 32];
        let policy = test_policy();

        let id1 = derive_descriptor_session_id(&group_pubkey, &policy, 1000);
        let id2 = derive_descriptor_session_id(&group_pubkey, &policy, 2000);
        assert_ne!(id1, id2);

        let id3 = derive_descriptor_session_id(&[2u8; 32], &policy, 1000);
        assert_ne!(id1, id3);

        let different_policy = WalletPolicy {
            recovery_tiers: vec![],
            version: 1,
        };
        let id4 = derive_descriptor_session_id(&group_pubkey, &different_policy, 1000);
        assert_ne!(id1, id4);
    }

    #[test]
    fn test_session_manager_get_mut() {
        let mut manager = DescriptorSessionManager::new();
        let policy = test_policy();

        manager
            .create_session(
                [1u8; 32],
                [2u8; 32],
                policy,
                "signet".into(),
                [1, 2].into(),
                [1, 2].into(),
            )
            .unwrap();

        let session = manager.get_session_mut(&[1u8; 32]).unwrap();
        session
            .add_contribution(1, "tpub1".into(), "aabb0011".into())
            .unwrap();

        let session = manager.get_session(&[1u8; 32]).unwrap();
        assert_eq!(session.contributions().len(), 1);
    }

    #[test]
    fn test_session_manager_default() {
        let manager = DescriptorSessionManager::default();
        assert!(manager.get_session(&[0u8; 32]).is_none());
    }

    #[test]
    fn test_contribution_phase_timeout() {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        let mut session = DescriptorSession::new(
            [1u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        );
        session.contribution_timeout = Duration::from_millis(1);

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();

        std::thread::sleep(Duration::from_millis(10));
        assert!(session.is_expired());
        assert_eq!(session.expired_phase(), Some("contribution"));
    }

    #[test]
    fn test_finalize_phase_timeout() {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        let mut session = DescriptorSession::new(
            [1u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        );
        session.finalize_timeout = Duration::from_millis(1);

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();
        session
            .add_contribution(2, "tpub2zzzzzzzzzzzzzzz".into(), "11223344".into())
            .unwrap();
        session
            .add_contribution(3, "tpub3zzzzzzzzzzzzzzz".into(), "55667788".into())
            .unwrap();
        assert!(session.contributions_complete_at.is_some());

        std::thread::sleep(Duration::from_millis(10));
        assert!(session.is_expired());
        assert_eq!(session.expired_phase(), Some("finalize"));
    }

    #[test]
    fn test_ack_phase_timeout() {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        let mut session = DescriptorSession::new(
            [1u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        );
        session.ack_phase_timeout = Duration::from_millis(1);

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();
        session
            .add_contribution(2, "tpub2zzzzzzzzzzzzzzz".into(), "11223344".into())
            .unwrap();
        session
            .add_contribution(3, "tpub3zzzzzzzzzzzzzzz".into(), "55667788".into())
            .unwrap();

        let finalized = FinalizedDescriptor {
            external: "tr(frost_key)".into(),
            internal: "tr(frost_key)/1".into(),
            policy_hash: [0; 32],
        };
        session.set_finalized(finalized).unwrap();
        assert!(session.finalized_at.is_some());

        std::thread::sleep(Duration::from_millis(10));
        assert!(session.is_expired());
        assert_eq!(session.expired_phase(), Some("ack"));
    }

    #[test]
    fn test_cleanup_returns_phase_reasons() {
        let mut manager = DescriptorSessionManager::with_timeout(Duration::from_secs(600)).unwrap();
        let policy = test_policy();

        {
            let session = manager
                .create_session(
                    [1u8; 32],
                    [2u8; 32],
                    policy,
                    "signet".into(),
                    [1, 2, 3].into(),
                    [1, 2, 3].into(),
                )
                .unwrap();
            session.contribution_timeout = Duration::from_millis(1);
        }

        std::thread::sleep(Duration::from_millis(10));
        let expired = manager.cleanup_expired();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, [1u8; 32]);
        assert_eq!(expired[0].1, "timeout:contribution");
    }

    #[test]
    fn test_duplicate_xpub_across_participants_rejected() {
        let mut session = test_session();

        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();

        let result = session.add_contribution(2, "tpub1zzzzzzzzzzzzzzz".into(), "11223344".into());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Duplicate xpub"));
    }

    #[test]
    fn test_persist_and_restore_proposed_session() {
        let mut session = test_session();
        let keys = nostr_sdk::Keys::generate();
        session.set_initiator(keys.public_key());
        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();

        let persisted = session.to_persisted();
        assert_eq!(persisted.session_id, [1u8; 32]);
        assert_eq!(persisted.state, PersistedSessionState::Proposed);
        assert_eq!(persisted.contributions.len(), 1);
        assert!(persisted.initiator.is_some());

        let restored = DescriptorSession::from_persisted(persisted).unwrap();
        assert_eq!(*restored.state(), DescriptorSessionState::Proposed);
        assert_eq!(restored.contributions().len(), 1);
        assert_eq!(restored.initiator(), Some(&keys.public_key()));
        assert_eq!(restored.network(), "signet");
    }

    #[test]
    fn test_persist_and_restore_finalized_session() {
        let mut session = test_session();
        session
            .add_contribution(1, "tpub1zzzzzzzzzzzzzzz".into(), "aabbccdd".into())
            .unwrap();
        session
            .add_contribution(2, "tpub2zzzzzzzzzzzzzzz".into(), "11223344".into())
            .unwrap();
        session
            .add_contribution(3, "tpub3zzzzzzzzzzzzzzz".into(), "55667788".into())
            .unwrap();

        let finalized = FinalizedDescriptor {
            external: "tr(frost_key,{pk(xpub1),pk(xpub2)})".into(),
            internal: "tr(frost_key,{pk(xpub1),pk(xpub2)})/1".into(),
            policy_hash: [0xAA; 32],
        };
        session.set_finalized(finalized).unwrap();

        let persisted = session.to_persisted();
        assert_eq!(persisted.state, PersistedSessionState::Finalized);
        assert!(persisted.descriptor.is_some());

        let restored = DescriptorSession::from_persisted(persisted).unwrap();
        assert_eq!(*restored.state(), DescriptorSessionState::Finalized);
        let desc = restored.descriptor().unwrap();
        assert!(desc.external.contains("frost_key"));
    }

    #[test]
    fn test_expired_sessions_cleaned_on_load() {
        let store = Arc::new(MemorySessionStore::new());
        let mut manager = DescriptorSessionManager::new();
        manager.set_store(store.clone());

        let persisted = PersistedDescriptorSession {
            session_id: [1u8; 32],
            group_pubkey: [2u8; 32],
            policy: test_policy(),
            network: "signet".into(),
            initiator: None,
            contributions: BTreeMap::new(),
            expected_contributors: [1u16, 2, 3].into_iter().collect(),
            descriptor: None,
            acks: HashSet::new(),
            nacks: HashSet::new(),
            expected_acks: [1u16, 2, 3].into_iter().collect(),
            state: PersistedSessionState::Proposed,
            created_at_unix: 1000,
            contributions_complete_at_unix: None,
            finalized_at_unix: None,
            timeout_secs: 1,
            contribution_timeout_secs: 1,
            finalize_timeout_secs: 1,
            ack_phase_timeout_secs: 1,
        };
        store.save(&persisted).unwrap();

        let loaded = manager.load_persisted_sessions().unwrap();
        assert_eq!(loaded, 0);
        assert!(manager.get_session(&[1u8; 32]).is_none());
        assert!(store.load(&[1u8; 32]).unwrap().is_none());
    }

    #[test]
    fn test_completed_sessions_cleaned_on_load() {
        let store = Arc::new(MemorySessionStore::new());
        let mut manager = DescriptorSessionManager::new();
        manager.set_store(store.clone());

        let persisted = PersistedDescriptorSession {
            session_id: [1u8; 32],
            group_pubkey: [2u8; 32],
            policy: test_policy(),
            network: "signet".into(),
            initiator: None,
            contributions: BTreeMap::new(),
            expected_contributors: [1u16, 2, 3].into_iter().collect(),
            descriptor: None,
            acks: HashSet::new(),
            nacks: HashSet::new(),
            expected_acks: [1u16, 2, 3].into_iter().collect(),
            state: PersistedSessionState::Complete,
            created_at_unix: super::now_unix(),
            contributions_complete_at_unix: None,
            finalized_at_unix: None,
            timeout_secs: 600,
            contribution_timeout_secs: 300,
            finalize_timeout_secs: 300,
            ack_phase_timeout_secs: 300,
        };
        store.save(&persisted).unwrap();

        let loaded = manager.load_persisted_sessions().unwrap();
        assert_eq!(loaded, 0);
        assert!(store.load(&[1u8; 32]).unwrap().is_none());
    }

    struct MemorySessionStore {
        sessions: parking_lot::RwLock<HashMap<[u8; 32], PersistedDescriptorSession>>,
    }

    impl MemorySessionStore {
        fn new() -> Self {
            Self {
                sessions: parking_lot::RwLock::new(HashMap::new()),
            }
        }
    }

    impl DescriptorSessionStore for MemorySessionStore {
        fn save(&self, session: &PersistedDescriptorSession) -> Result<()> {
            self.sessions
                .write()
                .insert(session.session_id, session.clone());
            Ok(())
        }

        fn load(&self, session_id: &[u8; 32]) -> Result<Option<PersistedDescriptorSession>> {
            Ok(self.sessions.read().get(session_id).cloned())
        }

        fn load_all(&self, limit: usize) -> Result<Vec<PersistedDescriptorSession>> {
            Ok(self.sessions.read().values().take(limit).cloned().collect())
        }

        fn delete(&self, session_id: &[u8; 32]) -> Result<()> {
            self.sessions.write().remove(session_id);
            Ok(())
        }
    }

    // === #417 round 3b: targeted unit tests killing the surviving mutations ===

    /// `now_unix` MUST return a value greater than zero — the UNIX epoch is
    /// 1970. A "return 0" or "return 1" regression would corrupt every
    /// `to_persisted` round-trip by recording sessions as if they were
    /// created decades in the past, which `unix_to_instant` then rejects
    /// as "too far in the past".
    #[test]
    fn now_unix_returns_current_epoch_seconds() {
        let t = now_unix();
        // Sanity: after Jan 1 2020 (1577836800).
        assert!(
            t > 1_577_836_800,
            "now_unix returned {t}, expected after 2020-01-01"
        );
    }

    /// `validate_session_timeout` is the gate for caller-supplied timeouts.
    /// Both bounds matter: zero is refused, exceeding the max is refused,
    /// and the upper boundary is INCLUSIVE (the max is allowed). A `>` ↔
    /// `>=` mutation would either silently allow timeouts past the cap or
    /// refuse the legal maximum.
    #[test]
    fn validate_session_timeout_enforces_bounds() {
        // Zero refused.
        assert!(validate_session_timeout(Duration::from_secs(0)).is_err());

        // One second accepted.
        assert!(validate_session_timeout(Duration::from_secs(1)).is_ok());

        // Exactly at the max boundary — INCLUSIVE.
        let max = Duration::from_secs(DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS);
        assert!(
            validate_session_timeout(max).is_ok(),
            "max boundary must be inclusive"
        );

        // One second past the max — refused.
        let over = Duration::from_secs(DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS + 1);
        assert!(validate_session_timeout(over).is_err());
    }

    /// `clamp_session_timeout` maps any out-of-range seconds value to the
    /// nearest in-range Duration. A `Default::default()` regression would
    /// return `Duration::ZERO`, defeating the whole point of the clamp.
    #[test]
    fn clamp_session_timeout_enforces_floor_and_ceiling() {
        // Zero clamps UP to 1 second (the floor).
        assert_eq!(clamp_session_timeout(0), Duration::from_secs(1));

        // Mid-range passes through.
        assert_eq!(clamp_session_timeout(60), Duration::from_secs(60));

        // Above max clamps DOWN to max.
        let beyond = DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS + 1_000;
        assert_eq!(
            clamp_session_timeout(beyond),
            Duration::from_secs(DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS)
        );
    }

    /// `instant_to_unix` converts a recent `Instant` into a unix
    /// timestamp anchored at `now`. A "return 0" or "return 1" regression
    /// would erase the time component entirely, breaking the persisted
    /// session round-trip.
    #[test]
    fn instant_to_unix_anchors_at_now_minus_elapsed() {
        let now: u64 = 1_700_000_000;
        let instant = Instant::now();
        // Elapsed is ~0 right after Instant::now(), so the result must
        // be very close to `now`.
        let result = instant_to_unix(now, instant);
        // Allow 1s of test scheduling slack.
        assert!(
            result == now || result == now - 1,
            "expected {now}±1, got {result}"
        );
    }

    /// `unix_to_instant` rejects timestamps in the future (allowing for
    /// MAX_FUTURE_SKEW_SECS slack). A `>` ↔ `>=` or `==` regression would
    /// either silently accept future timestamps or refuse exactly-now.
    #[test]
    fn unix_to_instant_rejects_far_future_and_accepts_present() {
        let now = now_unix();

        // Exactly `now` accepted (no skew needed).
        assert!(unix_to_instant(now, now, "test").is_ok());

        // Within the skew window accepted.
        assert!(
            unix_to_instant(now, now + crate::protocol::MAX_FUTURE_SKEW_SECS, "test").is_ok(),
            "skew-boundary timestamp must be accepted"
        );

        // Beyond the skew window refused.
        let far_future = now + crate::protocol::MAX_FUTURE_SKEW_SECS + 1;
        assert!(unix_to_instant(now, far_future, "test").is_err());
    }

    /// `discard_reason` reports a static label string. A regression that
    /// returns `Some("xyzzy")` or `Some("")` would silently inject a stub
    /// reason that downstream logging keys off, masking the real cause.
    #[test]
    fn discard_reason_returns_terminal_or_expired_when_flagged() {
        let session = test_session();
        // Terminal flag forces the "terminal or expired" reason.
        assert_eq!(
            discard_reason(&session, true),
            Some("terminal or expired"),
            "is_terminal must surface the terminal/expired reason"
        );
    }

    /// `discard_reason` returns None when the session is healthy AND
    /// `is_terminal == false`. A "delete !" regression on the network or
    /// contribution validity check would flip a healthy session into a
    /// discarded one, silently dropping in-flight coordination.
    #[test]
    fn discard_reason_returns_none_for_healthy_non_terminal_session() {
        let session = test_session();
        assert_eq!(discard_reason(&session, false), None);
    }

    /// `discard_reason` triggers on invalid network. The `>` boundary
    /// on `expected_contributors.len() > MAX_PARTICIPANTS` is similarly
    /// pinned in the next test, but here we cover the network gate
    /// (which mutations would flip with `!VALID_NETWORKS.contains` →
    /// `VALID_NETWORKS.contains`).
    #[test]
    fn discard_reason_flags_invalid_network() {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        let session = DescriptorSession::new(
            [1u8; 32],
            [2u8; 32],
            policy,
            "garbage-network".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        );
        assert_eq!(discard_reason(&session, false), Some("invalid network"));
    }

    /// `hash_policy` folds the policy version into the hash only when
    /// `version > 1`, so v0/v1 records (written before versioning existed)
    /// stay bit-identical. Two pins matter:
    ///   * v0 and v1 with identical tiers MUST collide — this is the
    ///     `> 1` boundary. A `>= 1` or `== 1` mutation would fold the
    ///     version for v1 and break the collision, which this test catches.
    ///   * v2 MUST differ from v1 — confirms the version is actually hashed
    ///     past the boundary (kills the "condition → false" mutation).
    #[test]
    fn derive_policy_hash_depends_on_version() {
        let mut v0 = test_policy();
        v0.version = 0;
        let mut v1 = test_policy();
        v1.version = 1;
        let mut v2 = test_policy();
        v2.version = 2;

        let h0 = derive_policy_hash(&v0);
        let h1 = derive_policy_hash(&v1);
        let h2 = derive_policy_hash(&v2);

        // `> 1` boundary: v0 and v1 are NOT folded, so identical tiers
        // collide. A `>= 1`/`== 1` mutant would fold v1 and break this.
        assert_eq!(h0, h1, "v0 and v1 must hash identically under `> 1`");

        // Past the boundary v2 is folded and must diverge.
        assert_ne!(h1, h2, "v2 must hash differently from v1");

        assert_ne!(h1, [0u8; 32], "hash must not be the all-zero pin");
    }

    /// `derive_policy_hash` MUST also depend on the recovery_tiers shape.
    /// Catches `> with == ` mutations on `hash_policy`'s "is there a tier
    /// to hash?" branches that would short-circuit different policies to
    /// the same hash.
    #[test]
    fn derive_policy_hash_depends_on_tier_shape() {
        let mut p1 = test_policy();
        let mut p2 = test_policy();
        // Same policy version but different timelock.
        p2.recovery_tiers[0].timelock_months = 12;
        assert_ne!(derive_policy_hash(&p1), derive_policy_hash(&p2));

        // Same policy version but different threshold.
        p1.recovery_tiers[0].threshold = 1;
        let mut p3 = test_policy();
        assert_ne!(derive_policy_hash(&p1), derive_policy_hash(&p3));

        // Removing all tiers also changes the hash.
        p3.recovery_tiers.clear();
        assert_ne!(derive_policy_hash(&p1), derive_policy_hash(&p3));
    }

    /// `DescriptorSession::session_id` returns the constructor input
    /// verbatim. A `Box::leak(Box::new([1; 32]))` regression would let
    /// every caller see a stubbed identity instead of the real session.
    #[test]
    fn descriptor_session_id_accessor_returns_construction_input() {
        let session = test_session();
        assert_eq!(session.session_id(), &[1u8; 32]);
        // And a different id is distinguishable.
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        let other = DescriptorSession::new(
            [9u8; 32],
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        );
        assert_eq!(other.session_id(), &[9u8; 32]);
    }

    /// `is_participant` returns true for share indices in EITHER the
    /// contributors or the acks set. A `||` ↔ `&&` regression would
    /// require membership in BOTH (true only for the intersection),
    /// silently rejecting participants who only appear in one role.
    #[test]
    fn is_participant_matches_either_role() {
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2].into();
        let acks: HashSet<u16> = [2, 3].into();
        let session = DescriptorSession::new(
            [0u8; 32],
            [0u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(60),
        );

        assert!(session.is_participant(1), "contributor-only");
        assert!(session.is_participant(2), "intersection");
        assert!(session.is_participant(3), "ack-only");
        assert!(!session.is_participant(4));

        // True/false constant return regression: outsiders must NOT
        // match.
        assert!(!session.is_participant(99));
    }

    /// `has_nacked` reflects nack-set membership exactly. A `true`/`false`
    /// constant-return regression would silently accept or reject every
    /// nack vote.
    #[test]
    fn has_nacked_tracks_individual_indices() {
        let mut session = test_session();
        assert!(!session.has_nacked(1));
        session.add_nack(1);
        assert!(session.has_nacked(1));
        assert!(!session.has_nacked(2));
        session.add_nack(2);
        assert!(session.has_nacked(2));
        assert!(session.has_nacked(1));
    }

    /// `add_nack` MUST persist the nack. A "replace with ()" regression
    /// would silently drop the nack vote, breaking downstream `has_nacked`
    /// queries.
    #[test]
    fn add_nack_persists_vote_to_set() {
        let mut session = test_session();
        session.add_nack(5);
        // Witness via has_nacked: independent code path, harder to game.
        assert!(session.has_nacked(5));
    }

    /// `is_failed` returns true ONLY when in the Failed state. A `false`-
    /// return regression would silently let failed sessions proceed
    /// through the coordination; a `true`-return regression would block
    /// every healthy session.
    #[test]
    fn is_failed_reflects_failed_state_only() {
        let mut session = test_session();
        assert!(!session.is_failed(), "Proposed is not failed");
        session.fail("test reason".into());
        assert!(session.is_failed());
    }

    /// `fail` MUST be a no-op when the session is already complete or
    /// already failed. The `&&` ↔ `||` mutation would let a fail() call
    /// after completion overwrite the Complete state, corrupting the
    /// final session record.
    #[test]
    fn fail_is_noop_when_already_complete_or_failed() {
        let mut session = test_session();
        session.state = DescriptorSessionState::Complete;
        session.fail("late failure".into());
        assert_eq!(
            *session.state(),
            DescriptorSessionState::Complete,
            "fail() must not overwrite Complete"
        );

        let mut session = test_session();
        session.fail("first".into());
        session.fail("second".into());
        // First failure reason persists.
        if let DescriptorSessionState::Failed(reason) = session.state() {
            assert_eq!(reason, "first", "second fail() must not overwrite first");
        } else {
            panic!("expected Failed state");
        }
    }

    /// `ack_count` and `expected_ack_count` return concrete sizes; constant-
    /// return mutations would corrupt the "have we reached threshold?"
    /// check downstream that drives session completion.
    #[test]
    fn ack_counts_reflect_set_sizes() {
        let mut session = test_session();
        // expected_ack_count from test_session is 3.
        assert_eq!(session.expected_ack_count(), 3);
        assert_eq!(session.ack_count(), 0);

        // Inject acks directly to avoid hash-verification path.
        session.acks.insert(1);
        assert_eq!(session.ack_count(), 1);
        session.acks.insert(2);
        assert_eq!(session.ack_count(), 2);
        session.acks.insert(2); // duplicate insert is a no-op for HashSet
        assert_eq!(
            session.ack_count(),
            2,
            "duplicate insert must not bump count"
        );
    }

    /// The persisted state mapping for `Failed` must preserve reasons
    /// shorter than 512 bytes verbatim. A `-=` ↔ `+=` regression on the
    /// truncation loop would either truncate excessively or run forever.
    #[test]
    fn to_persisted_failed_state_preserves_short_reason() {
        let mut session = test_session();
        let short = "a clear, descriptive failure reason";
        session.fail(short.into());
        let persisted = session.to_persisted();
        match persisted.state {
            PersistedSessionState::Failed(r) => {
                assert_eq!(r, short, "short reason must survive verbatim");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// The persisted state mapping for `Failed` truncates reasons longer
    /// than 512 bytes to 512 (or the nearest UTF-8 boundary below) + "...".
    /// Two mutations are pinned:
    ///   * `> with ==` on the length check: the 1014-byte reason here is
    ///     not exactly 512, so an `== 512` mutant would skip truncation and
    ///     the exact-equality assertion below would fail.
    ///   * `-=` ↔ `+=` on the char-boundary walk: a 3-byte `€` straddles
    ///     byte index 512 (it occupies bytes 511..514), so 512 is NOT a
    ///     char boundary. The real loop walks `end` DOWN to 511, dropping
    ///     the `€`; a `+=` mutant walks UP to 514, keeping it. Asserting
    ///     the `€` is absent and the prefix ends at byte 511 kills it.
    #[test]
    fn to_persisted_failed_state_truncates_long_reason() {
        let mut session = test_session();
        let long = format!("{}€{}", "x".repeat(511), "y".repeat(500));
        session.fail(long);
        let persisted = session.to_persisted();
        match persisted.state {
            PersistedSessionState::Failed(r) => {
                assert!(
                    r.ends_with("..."),
                    "truncated reason must terminate with '...'"
                );
                assert_eq!(
                    r,
                    format!("{}...", "x".repeat(511)),
                    "must truncate DOWN to the char boundary at byte 511"
                );
                assert!(
                    !r.contains('€'),
                    "`-=` loop must stop before the multibyte char, not after it"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// `DescriptorSessionManager::session_count` returns the actual count.
    /// A "return 0" / "return 1" regression would corrupt the
    /// MAX_ACTIVE_SESSIONS gate, either rejecting every new session or
    /// letting them all in.
    #[test]
    fn manager_session_count_reports_actual_size() {
        let mut mgr = DescriptorSessionManager::new();
        assert_eq!(mgr.session_count(), 0);

        let session = test_session();
        let sid = *session.session_id();
        mgr.sessions.insert(sid, session);
        assert_eq!(mgr.session_count(), 1);

        // Insert a second distinct-id session.
        let policy = test_policy();
        let contributors: HashSet<u16> = [1, 2, 3].into();
        let acks: HashSet<u16> = [1, 2, 3].into();
        let mut sid2 = [0u8; 32];
        sid2[0] = 0xAA;
        let second = DescriptorSession::new(
            sid2,
            [2u8; 32],
            policy,
            "signet".into(),
            contributors,
            acks,
            Duration::from_secs(600),
        );
        mgr.sessions.insert(sid2, second);
        assert_eq!(mgr.session_count(), 2);
    }

    /// `iter_sessions` MUST yield every stored session. A "return empty"
    /// regression would silently hide active sessions from callers that
    /// audit the manager state.
    #[test]
    fn manager_iter_sessions_yields_every_stored_entry() {
        let mut mgr = DescriptorSessionManager::new();
        let session = test_session();
        let sid = *session.session_id();
        mgr.sessions.insert(sid, session);

        let mut count = 0;
        for (got_id, _) in mgr.iter_sessions() {
            assert_eq!(got_id, &sid);
            count += 1;
        }
        assert_eq!(count, 1, "iterator must yield the inserted session");
    }

    // === #549: integration tests for persistence + load/migration paths ===

    use crate::descriptor_session_store::FileDescriptorSessionStore;
    use tempfile::tempdir;

    /// `persist_session` MUST actually write to the underlying store. A
    /// "replace with `()`" regression would silently no-op the save, and a
    /// process restart would lose the session forever.
    #[test]
    fn persist_session_writes_to_store() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sessions.redb");
        let store = Arc::new(FileDescriptorSessionStore::new(&path).unwrap());

        let mut mgr = DescriptorSessionManager::new();
        mgr.set_store(store.clone());
        let session = test_session();
        let sid = *session.session_id();
        mgr.sessions.insert(sid, session);
        mgr.persist_session(&sid);

        // Witness via the store directly — independent of any
        // load_persisted_sessions path the persist regression couldn't
        // mask.
        let loaded = store
            .load(&sid)
            .expect("store read must succeed")
            .expect("persisted session must be present in the store");
        assert_eq!(loaded.session_id, sid);
        assert_eq!(loaded.network, "signet");
    }

    /// `delete_persisted_session` MUST actually remove from the underlying
    /// store. A "replace with `()`" regression would silently no-op the
    /// delete, leaking storage on every completed session.
    #[test]
    fn delete_persisted_session_removes_from_store() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sessions.redb");
        let store = Arc::new(FileDescriptorSessionStore::new(&path).unwrap());

        let mut mgr = DescriptorSessionManager::new();
        mgr.set_store(store.clone());
        let session = test_session();
        let sid = *session.session_id();
        mgr.sessions.insert(sid, session);
        mgr.persist_session(&sid);
        assert!(
            store.load(&sid).unwrap().is_some(),
            "precondition: persisted"
        );

        mgr.delete_persisted_session(&sid);
        assert!(
            store.load(&sid).unwrap().is_none(),
            "delete_persisted_session must remove the entry from disk"
        );
    }

    /// `load_persisted_sessions` MUST report the exact count of restored
    /// sessions. A `+=` ↔ `-=` / `*=` mutation on the counter would corrupt
    /// the returned value, breaking process-startup health checks that
    /// log session restoration progress.
    #[test]
    fn load_persisted_sessions_returns_exact_loaded_count() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sessions.redb");
        let store = Arc::new(FileDescriptorSessionStore::new(&path).unwrap());

        // Pre-populate the store with 3 healthy proposed sessions.
        for i in 1..=3u8 {
            let mut sid = [0u8; 32];
            sid[0] = i;
            let policy = test_policy();
            let contributors: HashSet<u16> = [1, 2, 3].into();
            let acks: HashSet<u16> = [1, 2, 3].into();
            let session = DescriptorSession::new(
                sid,
                [2u8; 32],
                policy,
                "signet".into(),
                contributors,
                acks,
                Duration::from_secs(600),
            );
            let persisted = session.to_persisted();
            store.save(&persisted).unwrap();
        }

        let mut mgr = DescriptorSessionManager::new();
        mgr.set_store(store.clone());
        let loaded = mgr.load_persisted_sessions().unwrap();
        assert_eq!(
            loaded, 3,
            "load_persisted_sessions must return the exact count of restored sessions, not a corrupted value"
        );
        assert_eq!(mgr.session_count(), 3);
    }

    /// `load_persisted_sessions` MUST cap restoration at `MAX_SESSIONS` via two
    /// independent gates: the `store.load_all(MAX_SESSIONS)` read-cap at the
    /// start of the loader, and the in-loop `self.sessions.len() >= MAX_SESSIONS`
    /// overflow backstop that stops inserting once the active set is full.
    /// Pre-filling one in-memory session forces the backstop to fire after the
    /// read-capped batch tops the active set off at `MAX_SESSIONS`. A `>=` to `<`
    /// mutation breaks immediately (loaded 0); a `>=` to `>` mutation never breaks
    /// (loaded MAX_SESSIONS, overflowing the active set). Both are caught.
    #[test]
    fn load_persisted_sessions_caps_at_max_sessions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sessions.redb");
        let store = Arc::new(FileDescriptorSessionStore::new(&path).unwrap());

        for i in 0..(MAX_SESSIONS + 1) {
            let mut sid = [0u8; 32];
            sid[0] = (i / 256) as u8;
            sid[1] = (i % 256) as u8;
            let persisted = DescriptorSession::new(
                sid,
                [2u8; 32],
                test_policy(),
                "signet".into(),
                [1u16, 2, 3].into(),
                [1u16, 2, 3].into(),
                Duration::from_secs(600),
            )
            .to_persisted();
            store.save(&persisted).unwrap();
        }

        let mut mgr = DescriptorSessionManager::new();
        mgr.set_store(store.clone());

        // Seed one in-memory session so the read-capped batch tops the active
        // set off at MAX_SESSIONS and the in-loop overflow backstop fires.
        let mut seed_sid = [0u8; 32];
        seed_sid[0] = 0xff;
        let seed = DescriptorSession::new(
            seed_sid,
            [2u8; 32],
            test_policy(),
            "signet".into(),
            [1u16, 2, 3].into(),
            [1u16, 2, 3].into(),
            Duration::from_secs(600),
        );
        mgr.sessions.insert(seed_sid, seed);

        let loaded = mgr.load_persisted_sessions().unwrap();
        assert_eq!(
            loaded,
            MAX_SESSIONS - 1,
            "loader must stop inserting once the active set reaches MAX_SESSIONS"
        );
        assert_eq!(mgr.session_count(), MAX_SESSIONS);
    }

    /// `load_verified_wallet_policy` MUST reject a policy whose recomputed
    /// hash does not match the stored expectation. The `!=` ↔ `==` mutation
    /// inverts the gate: it would accept policies that fail the hash check
    /// and reject the legitimate ones. Test both branches.
    #[test]
    fn load_verified_wallet_policy_rejects_hash_mismatch_and_accepts_match() {
        let policy = test_policy();
        let policy_json = serde_json::to_value(&policy).unwrap();
        let real_hash = derive_policy_hash(&policy);

        // Correct hash: accepted.
        let loaded = load_verified_wallet_policy(&policy_json, &real_hash)
            .expect("matching hash must be accepted");
        assert_eq!(loaded.version, policy.version);

        // Wrong hash: rejected with a "does not match" message.
        let wrong_hash = [0u8; 32];
        let err = load_verified_wallet_policy(&policy_json, &wrong_hash)
            .expect_err("mismatched hash must be rejected");
        assert!(
            err.contains("does not match"),
            "rejection message must explain the hash mismatch: {err}"
        );
    }

    /// Round-trip integration: persist a Proposed session, drop the
    /// manager, recreate against the same store path, load. The session
    /// must come back with its state intact. Catches end-to-end regressions
    /// across the persist/serialize/deserialize/restore chain that no
    /// single in-memory test can catch.
    #[test]
    fn proposed_session_survives_manager_restart_via_file_store() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sessions.redb");

        let sid = [0xAA; 32];
        // Round 1: create + persist.
        {
            let store = Arc::new(FileDescriptorSessionStore::new(&path).unwrap());
            let mut mgr = DescriptorSessionManager::new();
            mgr.set_store(store);
            let policy = test_policy();
            let contributors: HashSet<u16> = [1, 2, 3].into();
            let acks: HashSet<u16> = [1, 2, 3].into();
            let session = DescriptorSession::new(
                sid,
                [2u8; 32],
                policy,
                "signet".into(),
                contributors,
                acks,
                Duration::from_secs(3600),
            );
            mgr.sessions.insert(sid, session);
            mgr.persist_session(&sid);
        }

        // Round 2: fresh manager + same store path.
        {
            let store = Arc::new(FileDescriptorSessionStore::new(&path).unwrap());
            let mut mgr = DescriptorSessionManager::new();
            mgr.set_store(store);
            let loaded = mgr.load_persisted_sessions().unwrap();
            assert_eq!(loaded, 1, "the persisted session must round-trip");
            assert!(mgr.get_session(&sid).is_some());
            assert_eq!(
                *mgr.get_session(&sid).unwrap().state(),
                DescriptorSessionState::Proposed
            );
        }
    }
}
