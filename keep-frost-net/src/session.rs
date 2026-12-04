// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use frost_secp256k1_tr::{
    keys::PublicKeyPackage,
    round1::{SigningCommitments, SigningNonces},
    round2::SignatureShare,
    Identifier, Signature, SigningPackage,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{FrostNetError, Result};
use crate::nonce_store::NonceStore;
use crate::protocol::{TaprootTweakPayload, KFP_VERSION};

pub fn derive_session_id(message: &[u8], participants: &[u16], threshold: u16) -> [u8; 32] {
    derive_session_id_salted(message, participants, threshold, &[])
}

/// Like [`derive_session_id`] but folds an extra `salt` into the preimage.
/// Signing failover uses a per-attempt salt so a re-sample over the same
/// participant set produces a distinct session id (and a distinct fresh nonce)
/// instead of colliding with the just-completed attempt's id and tripping the
/// replay guard. The salt is still bound to message+participants+threshold, so
/// it does not weaken replay protection against genuine external replays.
pub fn derive_session_id_salted(
    message: &[u8],
    participants: &[u16],
    threshold: u16,
    salt: &[u8],
) -> [u8; 32] {
    let mut sorted_participants = participants.to_vec();
    sorted_participants.sort();

    let mut preimage = Vec::with_capacity(64 + message.len() + participants.len() * 2 + salt.len());
    preimage.extend_from_slice(b"keep-frost-session-v1");
    preimage.push(KFP_VERSION);
    preimage.extend_from_slice(&threshold.to_be_bytes());
    preimage.extend_from_slice(&(sorted_participants.len() as u16).to_be_bytes());
    for p in &sorted_participants {
        preimage.extend_from_slice(&p.to_be_bytes());
    }
    preimage.extend_from_slice(&(message.len() as u32).to_be_bytes());
    preimage.extend_from_slice(message);
    if !salt.is_empty() {
        preimage.extend_from_slice(&(salt.len() as u32).to_be_bytes());
        preimage.extend_from_slice(salt);
    }

    keep_core::crypto::blake2b_256(&preimage)
}

/// Marks the taproot tweak in a session salt. A path index is below 2^31, so its
/// first byte is below 0x80 and no path can be read as a tweak or the reverse.
const SALT_TAPROOT_MARKER: [u8; 3] = [0xff, b'T', b'R'];

/// Marks the wallet chain in a session salt, after the path and the tweak. The
/// tweak's encoding is 4 or 36 bytes and the chain's 35, so a salt with a chain
/// is never a multiple of four past the attempt while one without is.
const SALT_CHAIN_MARKER: [u8; 3] = [0xff, b'W', b'C'];

fn salt_suffix(
    path: &[u32],
    tweak: Option<&TaprootTweakPayload>,
    wallet_chain: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut suffix = Vec::with_capacity(path.len() * 4 + 71);
    for index in path {
        suffix.extend_from_slice(&index.to_be_bytes());
    }
    if let Some(tweak) = tweak {
        suffix.extend_from_slice(&SALT_TAPROOT_MARKER);
        match tweak.merkle_root {
            None => suffix.push(0),
            Some(root) => {
                suffix.push(1);
                suffix.extend_from_slice(&root);
            }
        }
    }
    if let Some(chain) = wallet_chain {
        suffix.extend_from_slice(&SALT_CHAIN_MARKER);
        suffix.extend_from_slice(chain);
    }
    suffix
}

/// The salt a requester sends with `attempt` of a request at `path` with
/// `tweak` on `wallet_chain`: empty for a first attempt under the group key
/// itself (the id peers that predate salting derive), otherwise the attempt
/// followed by the path, the tweak and the chain. Folding them in gives
/// requests for different keys over one digest distinct session ids. With no
/// chain (the legacy one) the salt is the one peers that predate chains send.
pub fn session_salt(
    attempt: u64,
    path: &[u32],
    tweak: Option<&TaprootTweakPayload>,
    wallet_chain: Option<&[u8; 32]>,
) -> Vec<u8> {
    if attempt == 0 && path.is_empty() && tweak.is_none() && wallet_chain.is_none() {
        return Vec::new();
    }
    let mut salt = attempt.to_be_bytes().to_vec();
    salt.extend_from_slice(&salt_suffix(path, tweak, wallet_chain));
    salt
}

/// Whether `salt` is one [`session_salt`] produces for `path`, `tweak` and
/// `wallet_chain` at some attempt, so the session id the responder validates
/// against it is bound to the key the request asks it to sign with.
pub fn salt_binds(
    salt: &[u8],
    path: &[u32],
    tweak: Option<&TaprootTweakPayload>,
    wallet_chain: Option<&[u8; 32]>,
) -> bool {
    // The marker is unambiguous only after unhardened path indexes.
    if path
        .iter()
        .any(|&i| i >= crate::protocol::BIP32_HARDENED_INDEX_START)
    {
        return false;
    }
    if salt.is_empty() {
        return path.is_empty() && tweak.is_none() && wallet_chain.is_none();
    }
    salt.len() >= 8 && salt[8..] == salt_suffix(path, tweak, wallet_chain)[..]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    AwaitingCommitments,
    AwaitingShares,
    Complete,
    Failed,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSessionState {
    session_id: [u8; 32],
    message: Vec<u8>,
    #[serde(default)]
    message_type: String,
    threshold: u16,
    participants: Vec<u16>,
    #[serde(default)]
    derivation_path: Vec<u32>,
    #[serde(default)]
    taproot_tweak: Option<TaprootTweakPayload>,
    state: SessionState,
    commitments: Vec<(Vec<u8>, Vec<u8>)>,
    signature_shares: Vec<(Vec<u8>, Vec<u8>)>,
    our_nonces: Option<Vec<u8>>,
    our_commitment: Option<Vec<u8>>,
    rehydrations_used: u16,
    max_rehydrations: u16,
}

impl CachedSessionState {
    pub fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }
}

pub struct NetworkSession {
    session_id: [u8; 32],
    message: Vec<u8>,
    message_type: String,
    threshold: u16,
    participants: Vec<u16>,
    /// BIP-32 unhardened derivation path off the group pubkey (#487 PR3).
    /// Empty means "sign under the group key" (pre-#487 behavior). Non-empty
    /// means every participant tweaks its KeyPackage by the composite
    /// BIP-32 scalar before running round1/round2, and the aggregate
    /// signature verifies under the derived child pubkey.
    derivation_path: Vec<u32>,
    /// The BIP-341 tweak of a key-path spend, applied after the path tweak, so
    /// round 2 and aggregation use the key the round-1 commitment was made for.
    taproot_tweak: Option<TaprootTweakPayload>,
    /// The chaincode `derivation_path` derives under, resolved from this node's
    /// own state when the session was created. Never cached: a session with a
    /// path is not restored from the cache.
    wallet_chaincode: Option<Zeroizing<[u8; 32]>>,
    state: SessionState,
    created_at: Instant,
    timeout: Duration,
    commitments: BTreeMap<Identifier, SigningCommitments>,
    signature_shares: BTreeMap<Identifier, SignatureShare>,
    our_nonces: Option<SigningNonces>,
    our_commitment: Option<SigningCommitments>,
    signature: Option<Signature>,
    rehydrations_used: u16,
    max_rehydrations: u16,
}

impl NetworkSession {
    pub fn new(
        session_id: [u8; 32],
        message: Vec<u8>,
        threshold: u16,
        participants: Vec<u16>,
    ) -> Self {
        Self {
            session_id,
            message,
            message_type: String::new(),
            threshold,
            participants,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chaincode: None,
            state: SessionState::AwaitingCommitments,
            created_at: Instant::now(),
            timeout: Duration::from_secs(30),
            commitments: BTreeMap::new(),
            signature_shares: BTreeMap::new(),
            our_nonces: None,
            our_commitment: None,
            signature: None,
            rehydrations_used: 0,
            max_rehydrations: 3,
        }
    }

    pub fn with_max_rehydrations(mut self, max: u16) -> Self {
        self.max_rehydrations = max;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Lengthens the timeout to `timeout`, never shortening it.
    pub fn extend_timeout(&mut self, timeout: Duration) {
        self.timeout = self.timeout.max(timeout);
    }

    #[cfg(test)]
    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Requester-supplied domain label for `message`. Empty when unknown (e.g.
    /// a session predating the label or rehydrated from older cache state).
    pub fn message_type(&self) -> &str {
        &self.message_type
    }

    pub fn set_message_type(&mut self, message_type: String) {
        self.message_type = message_type;
    }

    /// BIP-32 unhardened derivation path off the group pubkey (#487 PR3).
    /// Empty means sign under the group key. Set by the responder when it
    /// accepts a `SignRequestPayload` that carries a non-empty path so the
    /// later round2 and aggregation steps see the same value the round1
    /// commitment was generated against.
    pub fn derivation_path(&self) -> &[u32] {
        &self.derivation_path
    }

    pub fn set_derivation_path(&mut self, path: Vec<u32>) {
        self.derivation_path = path;
    }

    pub fn taproot_tweak(&self) -> Option<TaprootTweakPayload> {
        self.taproot_tweak
    }

    pub fn set_taproot_tweak(&mut self, tweak: Option<TaprootTweakPayload>) {
        self.taproot_tweak = tweak;
    }

    pub fn wallet_chaincode(&self) -> Option<&[u8; 32]> {
        self.wallet_chaincode.as_deref()
    }

    pub fn set_wallet_chaincode(&mut self, chaincode: [u8; 32]) {
        self.wallet_chaincode = Some(Zeroizing::new(chaincode));
    }

    pub fn state(&self) -> SessionState {
        if self.created_at.elapsed() > self.timeout && self.state != SessionState::Complete {
            return SessionState::Expired;
        }
        self.state
    }

    pub fn is_participant(&self, share_index: u16) -> bool {
        self.participants.contains(&share_index)
    }

    pub fn participants(&self) -> &[u16] {
        &self.participants
    }

    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    pub fn set_our_nonces(&mut self, nonces: SigningNonces) {
        self.our_nonces = Some(nonces);
    }

    pub fn set_our_commitment(&mut self, commitment: SigningCommitments) {
        self.our_commitment = Some(commitment);
    }

    pub fn our_commitment(&self) -> Option<&SigningCommitments> {
        self.our_commitment.as_ref()
    }

    pub fn add_commitment(
        &mut self,
        share_index: u16,
        commitment: SigningCommitments,
    ) -> Result<()> {
        if share_index == 0 {
            return Err(FrostNetError::Protocol(
                "Invalid share_index: must be non-zero".into(),
            ));
        }

        // Accept commitments regardless of strict ordering. Real relays reorder
        // events, so a participant's commitment can arrive after we've already
        // started collecting shares (or after another participant's share).
        // Only refuse once the session is settled; aggregation is separately
        // gated on every participant having both a commitment and a share.
        if matches!(
            self.state(),
            SessionState::Complete | SessionState::Failed | SessionState::Expired
        ) {
            return Err(FrostNetError::Session("Not accepting commitments".into()));
        }

        if !self.is_participant(share_index) {
            return Err(FrostNetError::Session(format!(
                "Share {share_index} not a participant"
            )));
        }

        let id = Identifier::try_from(share_index)
            .map_err(|e| FrostNetError::Crypto(format!("Invalid identifier: {e}")))?;

        if self.commitments.contains_key(&id) {
            return Err(FrostNetError::Session("Duplicate commitment".into()));
        }

        self.commitments.insert(id, commitment);

        if self.state == SessionState::AwaitingCommitments
            && self.commitments.len() >= self.threshold as usize
        {
            self.state = SessionState::AwaitingShares;
        }

        Ok(())
    }

    pub fn commitments_needed(&self) -> usize {
        self.threshold.saturating_sub(self.commitments.len() as u16) as usize
    }

    pub fn has_all_commitments(&self) -> bool {
        self.commitments.len() >= self.threshold as usize
    }

    /// Participant indices (excluding `our_index`) for which `has_entry`
    /// reports no contribution. A participant index that fails `Identifier`
    /// conversion (only index 0, which is invalid for FROST and is rejected by
    /// `add_commitment`/`add_signature_share`, so it can't appear in a valid
    /// session) is treated as missing: it could never have contributed, and
    /// reporting it to failover just adds it to the excluded set where it
    /// matches no real peer, so this is harmless rather than a silent error.
    fn participants_missing<F>(&self, our_index: u16, has_entry: F) -> Vec<u16>
    where
        F: Fn(&Identifier) -> bool,
    {
        self.participants
            .iter()
            .copied()
            .filter(|&idx| idx != our_index)
            .filter(|&idx| {
                Identifier::try_from(idx)
                    .map(|id| !has_entry(&id))
                    .unwrap_or(true)
            })
            .collect()
    }

    /// Participant indices (excluding `our_index`) that have not submitted a
    /// commitment. Used by failover to exclude only peers that demonstrably
    /// failed to respond, leaving responsive peers eligible for the retry.
    pub fn uncommitted_participants(&self, our_index: u16) -> Vec<u16> {
        self.participants_missing(our_index, |id| self.commitments.contains_key(id))
    }

    /// Participant indices (excluding `our_index`) that have not submitted a
    /// signature share. Used by failover when commitments were pre-exchanged
    /// (so `uncommitted_participants` is empty) but some signers never produced
    /// a share before the round timed out.
    pub fn participants_missing_shares(&self, our_index: u16) -> Vec<u16> {
        self.participants_missing(our_index, |id| self.signature_shares.contains_key(id))
    }

    /// Build the FROST signing package from the collected commitments.
    ///
    /// Correctness invariant (load-bearing now that delivery order is relaxed):
    /// every signer must sign over the *identical* commitment subset. A
    /// `SigningPackage` built from a different commitment set produces shares
    /// that aggregation will reject. The session only admits exactly `threshold`
    /// participants, so the commitment map must not exceed that count.
    pub fn get_signing_package(&self) -> Result<SigningPackage> {
        if !self.has_all_commitments() {
            return Err(FrostNetError::Session("Not enough commitments".into()));
        }

        debug_assert!(
            self.commitments.len() == self.threshold as usize,
            "signing package must cover exactly `threshold` commitments; \
             signers diverging on the commitment subset will fail aggregation"
        );

        Ok(SigningPackage::new(self.commitments.clone(), &self.message))
    }

    pub fn add_signature_share(&mut self, share_index: u16, share: SignatureShare) -> Result<()> {
        if share_index == 0 {
            return Err(FrostNetError::Protocol(
                "Invalid share_index: must be non-zero".into(),
            ));
        }

        // Buffer shares even if a peer's share arrives before all commitments
        // (relay reordering). Aggregation is gated on every participant having
        // both a commitment and a share, so holding an early share is safe.
        if matches!(
            self.state(),
            SessionState::Complete | SessionState::Failed | SessionState::Expired
        ) {
            return Err(FrostNetError::Session("Not accepting shares".into()));
        }

        if !self.is_participant(share_index) {
            return Err(FrostNetError::Session(format!(
                "Share {share_index} not a participant"
            )));
        }

        let id = Identifier::try_from(share_index)
            .map_err(|e| FrostNetError::Crypto(format!("Invalid identifier: {e}")))?;

        if self.signature_shares.contains_key(&id) {
            return Err(FrostNetError::Session("Duplicate signature share".into()));
        }

        self.signature_shares.insert(id, share);
        Ok(())
    }

    pub fn shares_needed(&self) -> usize {
        self.threshold
            .saturating_sub(self.signature_shares.len() as u16) as usize
    }

    pub fn has_all_shares(&self) -> bool {
        self.signature_shares.len() >= self.threshold as usize
    }

    /// Every participant has provided both a commitment and a signature share,
    /// so the commitment set and the share set match exactly, the precondition
    /// for `frost::aggregate`. Gating on this (rather than a bare share count)
    /// makes the coordinator tolerant of reordered relay delivery: a share that
    /// arrives before its commitment is held until the commitment shows up,
    /// instead of triggering an aggregate over a mismatched id set.
    pub fn ready_to_aggregate(&self) -> bool {
        self.participants.iter().all(|&p| {
            Identifier::try_from(p)
                .map(|id| {
                    self.commitments.contains_key(&id) && self.signature_shares.contains_key(&id)
                })
                .unwrap_or(false)
        })
    }

    pub fn try_aggregate(&mut self, pubkey_pkg: &PublicKeyPackage) -> Result<Option<[u8; 64]>> {
        if !self.ready_to_aggregate() {
            return Ok(None);
        }

        let signing_package = self.get_signing_package()?;

        match frost_secp256k1_tr::aggregate(&signing_package, &self.signature_shares, pubkey_pkg) {
            Ok(signature) => {
                pubkey_pkg
                    .verifying_key()
                    .verify(&self.message, &signature)
                    .map_err(|e| {
                        self.state = SessionState::Failed;
                        FrostNetError::Crypto(format!("Signature verification failed: {e}"))
                    })?;

                let serialized = signature
                    .serialize()
                    .map_err(|e| FrostNetError::Crypto(format!("Serialize signature: {e}")))?;

                let bytes = serialized.as_slice();
                if bytes.len() != 64 {
                    return Err(FrostNetError::Crypto("Invalid signature length".into()));
                }

                let mut result = [0u8; 64];
                result.copy_from_slice(bytes);

                self.signature = Some(signature);
                self.state = SessionState::Complete;

                Ok(Some(result))
            }
            Err(e) => {
                let commit_ids: Vec<String> = self
                    .commitments
                    .keys()
                    .map(|id| hex::encode(id.serialize()))
                    .collect();
                let share_ids: Vec<String> = self
                    .signature_shares
                    .keys()
                    .map(|id| hex::encode(id.serialize()))
                    .collect();
                self.state = SessionState::Failed;
                Err(FrostNetError::Crypto(format!(
                    "Aggregation failed: {e} (commitment_ids={commit_ids:?} share_ids={share_ids:?})"
                )))
            }
        }
    }

    pub fn signature(&self) -> Option<&Signature> {
        self.signature.as_ref()
    }

    pub fn is_complete(&self) -> bool {
        self.state == SessionState::Complete
    }

    pub fn is_expired(&self) -> bool {
        self.state() == SessionState::Expired
    }

    pub fn elapsed(&self) -> Duration {
        self.created_at.elapsed()
    }

    pub fn take_our_nonces(&mut self) -> Option<SigningNonces> {
        self.our_nonces.take()
    }

    pub fn rehydrations_used(&self) -> u16 {
        self.rehydrations_used
    }

    pub fn max_rehydrations(&self) -> u16 {
        self.max_rehydrations
    }

    pub fn can_rehydrate(&self) -> bool {
        self.rehydrations_used < self.max_rehydrations
    }

    pub fn to_cached_state(&self) -> Result<CachedSessionState> {
        let commitments = self
            .commitments
            .iter()
            .map(|(id, c)| {
                let c_bytes = c
                    .serialize()
                    .map_err(|e| FrostNetError::Crypto(format!("Serialize commitment: {e}")))?;
                Ok((id.serialize(), c_bytes))
            })
            .collect::<Result<Vec<_>>>()?;

        let signature_shares = self
            .signature_shares
            .iter()
            .map(|(id, s)| (id.serialize(), s.serialize()))
            .collect::<Vec<_>>();

        let our_nonces = self
            .our_nonces
            .as_ref()
            .map(|n| {
                n.serialize()
                    .map_err(|e| FrostNetError::Crypto(format!("Serialize nonces: {e}")))
            })
            .transpose()?;

        let our_commitment = self
            .our_commitment
            .as_ref()
            .map(|c| {
                c.serialize()
                    .map_err(|e| FrostNetError::Crypto(format!("Serialize commitment: {e}")))
            })
            .transpose()?;

        Ok(CachedSessionState {
            session_id: self.session_id,
            message: self.message.clone(),
            message_type: self.message_type.clone(),
            threshold: self.threshold,
            participants: self.participants.clone(),
            derivation_path: self.derivation_path.clone(),
            taproot_tweak: self.taproot_tweak,
            state: self.state,
            commitments,
            signature_shares,
            our_nonces,
            our_commitment,
            rehydrations_used: self.rehydrations_used,
            max_rehydrations: self.max_rehydrations,
        })
    }

    const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
    const MAX_PARTICIPANTS: usize = 256;
    const MAX_COMMITMENTS: usize = 256;
    const MAX_SIGNATURE_SHARES: usize = 256;

    pub fn from_cached_state(cached: CachedSessionState) -> Result<Self> {
        // The cache is validated against the unsalted session id below, which
        // binds neither a path nor a tweak, so a cache claiming one is refused
        // rather than trusted.
        if !cached.derivation_path.is_empty() || cached.taproot_tweak.is_some() {
            return Err(FrostNetError::Session(
                "A cached session with a derivation path or taproot tweak cannot be restored"
                    .into(),
            ));
        }
        if cached.message.len() > Self::MAX_MESSAGE_SIZE {
            return Err(FrostNetError::Session(format!(
                "Message too large: {} bytes (max {})",
                cached.message.len(),
                Self::MAX_MESSAGE_SIZE
            )));
        }

        if cached.participants.len() > Self::MAX_PARTICIPANTS {
            return Err(FrostNetError::Session(format!(
                "Too many participants: {} (max {})",
                cached.participants.len(),
                Self::MAX_PARTICIPANTS
            )));
        }

        if cached.commitments.len() > Self::MAX_COMMITMENTS {
            return Err(FrostNetError::Session(format!(
                "Too many commitments: {} (max {})",
                cached.commitments.len(),
                Self::MAX_COMMITMENTS
            )));
        }

        if cached.signature_shares.len() > Self::MAX_SIGNATURE_SHARES {
            return Err(FrostNetError::Session(format!(
                "Too many signature shares: {} (max {})",
                cached.signature_shares.len(),
                Self::MAX_SIGNATURE_SHARES
            )));
        }

        let expected_id =
            derive_session_id(&cached.message, &cached.participants, cached.threshold);
        if cached.session_id != expected_id {
            return Err(FrostNetError::Session(format!(
                "Session ID mismatch: expected {}, got {}",
                hex::encode(expected_id),
                hex::encode(cached.session_id)
            )));
        }

        if cached.rehydrations_used >= cached.max_rehydrations {
            return Err(FrostNetError::RehydrationLimitExceeded {
                session_id: hex::encode(cached.session_id),
                used: cached.rehydrations_used,
                max: cached.max_rehydrations,
            });
        }

        let mut commitments = BTreeMap::new();
        for (id_bytes, c_bytes) in cached.commitments {
            let id = Identifier::deserialize(&id_bytes)
                .map_err(|e| FrostNetError::Crypto(format!("Deserialize identifier: {e}")))?;
            let commitment = SigningCommitments::deserialize(&c_bytes)
                .map_err(|e| FrostNetError::Crypto(format!("Deserialize commitment: {e}")))?;
            commitments.insert(id, commitment);
        }

        let mut signature_shares = BTreeMap::new();
        for (id_bytes, s_bytes) in cached.signature_shares {
            let id = Identifier::deserialize(&id_bytes)
                .map_err(|e| FrostNetError::Crypto(format!("Deserialize identifier: {e}")))?;
            let share = SignatureShare::deserialize(&s_bytes)
                .map_err(|e| FrostNetError::Crypto(format!("Deserialize share: {e}")))?;
            signature_shares.insert(id, share);
        }

        let our_nonces = cached
            .our_nonces
            .map(|bytes| {
                SigningNonces::deserialize(&bytes)
                    .map_err(|e| FrostNetError::Crypto(format!("Deserialize nonces: {e}")))
            })
            .transpose()?;

        let our_commitment = cached
            .our_commitment
            .map(|bytes| {
                SigningCommitments::deserialize(&bytes)
                    .map_err(|e| FrostNetError::Crypto(format!("Deserialize commitment: {e}")))
            })
            .transpose()?;

        Ok(Self {
            session_id: cached.session_id,
            message: cached.message,
            message_type: cached.message_type,
            threshold: cached.threshold,
            participants: cached.participants,
            derivation_path: cached.derivation_path,
            taproot_tweak: cached.taproot_tweak,
            wallet_chaincode: None,
            state: cached.state,
            created_at: Instant::now(),
            timeout: Duration::from_secs(30),
            commitments,
            signature_shares,
            our_nonces,
            our_commitment,
            signature: None,
            rehydrations_used: cached.rehydrations_used + 1,
            max_rehydrations: cached.max_rehydrations,
        })
    }
}

pub struct SessionManager {
    active_sessions: HashMap<[u8; 32], NetworkSession>,
    completed_sessions: HashSet<[u8; 32]>,
    completed_order: VecDeque<[u8; 32]>,
    max_completed_history: usize,
    session_timeout: Duration,
    nonce_store: Option<Arc<dyn NonceStore>>,
    max_rehydrations: u16,
}

pub(crate) fn validate_session_id(
    session_id: [u8; 32],
    message: &[u8],
    participants: &[u16],
    threshold: u16,
    salt: &[u8],
) -> Result<()> {
    let expected_id = derive_session_id_salted(message, participants, threshold, salt);
    if session_id != expected_id {
        return Err(FrostNetError::Session(format!(
            "Session ID mismatch: expected {}, got {}",
            hex::encode(expected_id),
            hex::encode(session_id)
        )));
    }
    Ok(())
}

impl SessionManager {
    const MAX_ACTIVE_SESSIONS: usize = 256;

    pub fn new() -> Self {
        Self {
            active_sessions: HashMap::new(),
            completed_sessions: HashSet::new(),
            completed_order: VecDeque::new(),
            max_completed_history: 1000,
            // A responder creates a fresh session per failover attempt (each
            // attempt rederives a distinct session id from its participant set),
            // so a responder session only needs to outlive a single requester
            // round, not the whole failover window. Bound it to the round
            // timeout plus margin for clock skew and relay latency. A consumed
            // single-use nonce held by an abandoned session is then released in
            // ~SIGNING_ROUND_TIMEOUT rather than ~60s, so a burst of failovers
            // can't drain responder nonce pools or fill the session table while
            // requesters abandon rounds after SIGNING_ROUND_TIMEOUT.
            session_timeout: crate::node::SIGNING_ROUND_TIMEOUT
                .saturating_add(Duration::from_secs(5)),
            nonce_store: None,
            max_rehydrations: 3,
        }
    }

    pub fn with_nonce_store(mut self, store: Arc<dyn NonceStore>) -> Self {
        self.nonce_store = Some(store);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.session_timeout = timeout;
        self
    }

    pub fn with_max_rehydrations(mut self, max: u16) -> Self {
        self.max_rehydrations = max;
        self
    }

    pub fn create_session(
        &mut self,
        session_id: [u8; 32],
        message: Vec<u8>,
        threshold: u16,
        participants: Vec<u16>,
    ) -> Result<&mut NetworkSession> {
        self.create_session_salted(session_id, message, threshold, participants, &[])
    }

    pub fn create_session_salted(
        &mut self,
        session_id: [u8; 32],
        message: Vec<u8>,
        threshold: u16,
        participants: Vec<u16>,
        salt: &[u8],
    ) -> Result<&mut NetworkSession> {
        validate_session_id(session_id, &message, &participants, threshold, salt)?;

        if self.completed_sessions.contains(&session_id) {
            return Err(FrostNetError::ReplayDetected(hex::encode(session_id)));
        }

        if let Some(ref store) = self.nonce_store {
            if store.is_consumed(&session_id) {
                return Err(FrostNetError::NonceConsumed(hex::encode(session_id)));
            }
        }

        if let Some(existing) = self.active_sessions.get(&session_id) {
            if !existing.is_expired() {
                return Err(FrostNetError::Session("Session already active".into()));
            }
            self.active_sessions.remove(&session_id);
        }

        self.cleanup_expired();
        if self.active_sessions.len() >= Self::MAX_ACTIVE_SESSIONS {
            return Err(FrostNetError::Session("Too many active sessions".into()));
        }

        let session = NetworkSession::new(session_id, message, threshold, participants)
            .with_timeout(self.session_timeout);

        self.active_sessions.insert(session_id, session);
        Ok(self
            .active_sessions
            .get_mut(&session_id)
            .expect("just inserted"))
    }

    pub fn get_session(&self, session_id: &[u8; 32]) -> Option<&NetworkSession> {
        self.active_sessions.get(session_id)
    }

    pub fn get_session_mut(&mut self, session_id: &[u8; 32]) -> Option<&mut NetworkSession> {
        self.active_sessions.get_mut(session_id)
    }

    pub fn get_or_create_session(
        &mut self,
        session_id: [u8; 32],
        message: Vec<u8>,
        threshold: u16,
        participants: Vec<u16>,
    ) -> Result<&mut NetworkSession> {
        self.get_or_create_session_salted(session_id, message, threshold, participants, &[])
    }

    pub fn get_or_create_session_salted(
        &mut self,
        session_id: [u8; 32],
        message: Vec<u8>,
        threshold: u16,
        participants: Vec<u16>,
        salt: &[u8],
    ) -> Result<&mut NetworkSession> {
        validate_session_id(session_id, &message, &participants, threshold, salt)?;

        if self.completed_sessions.contains(&session_id) {
            return Err(FrostNetError::ReplayDetected(hex::encode(session_id)));
        }

        if let Some(ref store) = self.nonce_store {
            if store.is_consumed(&session_id) {
                return Err(FrostNetError::NonceConsumed(hex::encode(session_id)));
            }
        }

        if let Some(existing) = self.active_sessions.get(&session_id) {
            if !existing.is_expired() {
                if existing.message() != message
                    || existing.threshold() != threshold
                    || existing.participants() != participants
                {
                    return Err(FrostNetError::Session("Session parameters mismatch".into()));
                }
                return Ok(self
                    .active_sessions
                    .get_mut(&session_id)
                    .expect("just checked"));
            }
            self.active_sessions.remove(&session_id);
        }

        self.cleanup_expired();
        if self.active_sessions.len() >= Self::MAX_ACTIVE_SESSIONS {
            return Err(FrostNetError::Session("Too many active sessions".into()));
        }
        let session = NetworkSession::new(session_id, message, threshold, participants)
            .with_timeout(self.session_timeout);
        self.active_sessions.insert(session_id, session);

        Ok(self
            .active_sessions
            .get_mut(&session_id)
            .expect("just inserted"))
    }

    pub fn abandon_session(&mut self, session_id: &[u8; 32]) {
        self.active_sessions.remove(session_id);
    }

    /// Abandon every active session, returning how many were dropped.
    ///
    /// Deliberately not routed through `complete_session`. That history is a
    /// refuse-list, so adding ids would tighten replay detection rather than
    /// loosen it; the cost is that it is bounded and evicts oldest-first. Up to
    /// `MAX_ACTIVE_SESSIONS` ids at once would push out that many genuine
    /// completed ids, which is the way this could actually mask a later replay.
    /// Nothing is given up by leaving them out: a session that got as far as
    /// holding nonces already recorded its id in the nonce store, which is
    /// durable across restarts where this history is not.
    pub fn abandon_all(&mut self) -> usize {
        let count = self.active_sessions.len();
        self.active_sessions.clear();
        count
    }

    pub fn complete_session(&mut self, session_id: &[u8; 32]) {
        self.active_sessions.remove(session_id);

        if !self.completed_sessions.contains(session_id) {
            self.completed_sessions.insert(*session_id);
            self.completed_order.push_back(*session_id);
        }

        while self.completed_sessions.len() > self.max_completed_history {
            if let Some(oldest) = self.completed_order.pop_front() {
                self.completed_sessions.remove(&oldest);
            } else {
                break;
            }
        }
    }

    pub fn cleanup_expired(&mut self) {
        self.active_sessions
            .retain(|_, session| !session.is_expired());
    }

    pub fn active_count(&self) -> usize {
        self.active_sessions.len()
    }

    #[cfg(test)]
    pub(crate) fn completed_len(&self) -> usize {
        self.completed_sessions.len()
    }

    pub fn is_replay(&self, session_id: &[u8; 32]) -> bool {
        self.completed_sessions.contains(session_id)
    }

    pub fn is_nonce_consumed(&self, session_id: &[u8; 32]) -> bool {
        if let Some(ref store) = self.nonce_store {
            return store.is_consumed(session_id);
        }
        false
    }

    pub fn record_nonce_consumption(&self, session_id: &[u8; 32]) -> Result<()> {
        if let Some(ref store) = self.nonce_store {
            store.record(session_id)?;
        }
        Ok(())
    }

    pub fn rehydrate_session(&mut self, cached: CachedSessionState) -> Result<&mut NetworkSession> {
        let session_id = *cached.session_id();

        if self.completed_sessions.contains(&session_id) {
            return Err(FrostNetError::ReplayDetected(hex::encode(session_id)));
        }

        if let Some(ref store) = self.nonce_store {
            if store.is_consumed(&session_id) {
                return Err(FrostNetError::NonceConsumed(hex::encode(session_id)));
            }
        }

        if let Some(existing) = self.active_sessions.get(&session_id) {
            if !existing.is_expired() {
                return Err(FrostNetError::Session("Session already active".into()));
            }
            self.active_sessions.remove(&session_id);
        }

        self.cleanup_expired();
        if self.active_sessions.len() >= Self::MAX_ACTIVE_SESSIONS {
            return Err(FrostNetError::Session("Too many active sessions".into()));
        }

        let mut session = NetworkSession::from_cached_state(cached)?;
        session.timeout = self.session_timeout;

        self.active_sessions.insert(session_id, session);
        Ok(self
            .active_sessions
            .get_mut(&session_id)
            .expect("just inserted"))
    }

    pub fn cache_and_remove_session(
        &mut self,
        session_id: &[u8; 32],
    ) -> Result<Option<CachedSessionState>> {
        if let Some(session) = self.active_sessions.get(session_id) {
            let state = session.state();
            if state == SessionState::Complete || state == SessionState::Failed {
                self.active_sessions.remove(session_id);
                return Ok(None);
            }
            if !session.can_rehydrate() {
                self.active_sessions.remove(session_id);
                return Ok(None);
            }
            let cached = session.to_cached_state()?;
            self.active_sessions.remove(session_id);
            Ok(Some(cached))
        } else {
            Ok(None)
        }
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonce_store::MemoryNonceStore;

    /// Every (path, tweak, chain) combination gets its own salt, at every
    /// attempt, and only that salt is accepted for it. Includes the pair a
    /// marker that could start a path index would confuse: a tweak against a
    /// path one index longer whose last index spells the marker and flag. Paths
    /// here are unhardened, as protocol validation guarantees before any salt
    /// is checked. A salt without a chain is what a peer that predates chains
    /// sends and checks, so a chain's salt never binds without it.
    #[test]
    fn salts_bind_the_path_taproot_tweak_and_wallet_chain() {
        let root = |b: u8| TaprootTweakPayload {
            merkle_root: Some([b; 32]),
        };
        let bip86 = TaprootTweakPayload::default();
        let long_path: Vec<u32> = (0..8).map(|i| 0x7452_0100 + i).collect();
        let chain_a = [0xa1u8; 32];
        let mut combos = Vec::new();
        for chain in [None, Some(chain_a), Some([0xb2u8; 32])] {
            for (path, tweak) in [
                (vec![], None),
                (vec![0, 1], None),
                (vec![0, 1], Some(bip86)),
                (vec![0, 1], Some(root(1))),
                (vec![0, 1], Some(root(2))),
                (vec![], Some(bip86)),
                (vec![], Some(root(1))),
                (long_path.clone(), None),
                (long_path.clone(), Some(bip86)),
                (vec![0, 1, 0x7452_0100], None),
            ] {
                combos.push((path, tweak, chain));
            }
        }
        let mut seen = HashSet::new();
        for attempt in [0u64, 1, 7] {
            for (path, tweak, chain) in &combos {
                let salt = session_salt(attempt, path, tweak.as_ref(), chain.as_ref());
                assert!(
                    seen.insert(salt.clone()),
                    "{attempt} {path:?} {tweak:?} {chain:?}"
                );
                for (other_path, other_tweak, other_chain) in &combos {
                    assert_eq!(
                        salt_binds(
                            &salt,
                            other_path,
                            other_tweak.as_ref(),
                            other_chain.as_ref()
                        ),
                        (other_path, other_tweak, other_chain) == (path, tweak, chain),
                        "{attempt} {path:?} {tweak:?} {chain:?} vs {other_path:?} {other_tweak:?} {other_chain:?}"
                    );
                }
            }
        }
        assert!(
            session_salt(0, &[], None, None).is_empty(),
            "the pre-salt id is kept"
        );
        assert_eq!(
            session_salt(0, &[0, 5], None, None)[8..],
            [0, 0, 0, 0, 0, 0, 0, 5]
        );
        assert!(!session_salt(0, &[], None, Some(&chain_a)).is_empty());
    }

    #[test]
    fn a_cached_session_with_a_path_or_tweak_is_not_restored() {
        let message = vec![9u8; 32];
        let session_id = derive_session_id(&message, &[1, 2], 2);
        let mut session = NetworkSession::new(session_id, message, 2, vec![1, 2]);
        let tweak = TaprootTweakPayload {
            merkle_root: Some([4; 32]),
        };
        assert!(NetworkSession::from_cached_state(session.to_cached_state().unwrap()).is_ok());
        session.set_taproot_tweak(Some(tweak));
        assert!(NetworkSession::from_cached_state(session.to_cached_state().unwrap()).is_err());
        session.set_taproot_tweak(None);
        session.set_derivation_path(vec![0, 1]);
        assert!(NetworkSession::from_cached_state(session.to_cached_state().unwrap()).is_err());
    }

    #[test]
    fn a_hardened_path_never_binds_a_salt() {
        let hardened = [0u32, crate::protocol::BIP32_HARDENED_INDEX_START];
        for tweak in [None, Some(TaprootTweakPayload::default())] {
            let salt = session_salt(0, &hardened, tweak.as_ref(), None);
            assert!(!salt_binds(&salt, &hardened, tweak.as_ref(), None));
        }
    }

    #[test]
    fn test_session_lifecycle() {
        let message = b"test message".to_vec();
        let participants = vec![1, 2, 3];
        let threshold = 2;
        let session_id = derive_session_id(&message, &participants, threshold);
        let session = NetworkSession::new(session_id, message, threshold, participants);

        assert_eq!(session.state(), SessionState::AwaitingCommitments);
        assert_eq!(session.commitments_needed(), 2);
    }

    // Relays reorder events: a participant's signature share can arrive before
    // its commitment. The session must buffer both and aggregate only once
    // every participant has both; never aggregate a share whose commitment is
    // missing (which used to produce `Aggregation failed: Unknown identifier`).
    #[test]
    fn test_aggregation_tolerates_reordered_share_before_commitment() {
        use keep_core::frost::{ThresholdConfig, TrustedDealer};

        let (shares, pubkey_pkg) = TrustedDealer::new(ThresholdConfig::two_of_three())
            .generate("reorder-test")
            .unwrap();

        // Participants 1 and 2 (identifiers from shares[0], shares[1]).
        let kp1 = shares[0].key_package().unwrap();
        let kp2 = shares[1].key_package().unwrap();
        let (nonces1, commit1) = keep_core::frost::commit_checked(kp1.signing_share()).unwrap();
        let (nonces2, commit2) = keep_core::frost::commit_checked(kp2.signing_share()).unwrap();

        let message = b"reorder message".to_vec();
        let participants = vec![1u16, 2u16];
        let threshold = 2u16;
        let session_id = derive_session_id(&message, &participants, threshold);

        // Both signers sign over the same full commitment set.
        let mut commit_map = BTreeMap::new();
        commit_map.insert(Identifier::try_from(1u16).unwrap(), commit1);
        commit_map.insert(Identifier::try_from(2u16).unwrap(), commit2);
        let signing_package = SigningPackage::new(commit_map, &message);
        let share1 = frost_secp256k1_tr::round2::sign(&signing_package, &nonces1, &kp1).unwrap();
        let share2 = frost_secp256k1_tr::round2::sign(&signing_package, &nonces2, &kp2).unwrap();

        let mut session = NetworkSession::new(session_id, message, threshold, participants);

        // Worst-case ordering: a share arrives before any commitment.
        session.add_signature_share(1, share1).unwrap();
        assert!(
            session.try_aggregate(&pubkey_pkg).unwrap().is_none(),
            "must not aggregate with a share but no matching commitment"
        );

        session.add_commitment(2, commit2).unwrap();
        session.add_signature_share(2, share2).unwrap();
        // Threshold shares present, but participant 1's commitment is still
        // missing: must hold, not error.
        assert!(
            session.try_aggregate(&pubkey_pkg).unwrap().is_none(),
            "must not aggregate until every participant has a commitment"
        );

        // The late commitment completes the set.
        session.add_commitment(1, commit1).unwrap();
        let sig = session
            .try_aggregate(&pubkey_pkg)
            .expect("aggregate must not error")
            .expect("aggregate must produce a signature");
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn test_session_manager_replay_protection() {
        let mut manager = SessionManager::new();
        let message = vec![];
        let participants = vec![1, 2];
        let threshold = 2;
        let session_id = derive_session_id(&message, &participants, threshold);

        manager
            .create_session(session_id, message.clone(), threshold, participants.clone())
            .unwrap();
        manager.complete_session(&session_id);

        let result = manager.create_session(session_id, message, threshold, participants);
        assert!(result.is_err());
        assert!(manager.is_replay(&session_id));
    }

    #[test]
    fn test_participant_check() {
        let message = vec![];
        let participants = vec![1, 2, 3];
        let threshold = 2;
        let session_id = derive_session_id(&message, &participants, threshold);
        let session = NetworkSession::new(session_id, message, threshold, participants);
        assert!(session.is_participant(1));
        assert!(session.is_participant(2));
        assert!(!session.is_participant(4));
    }

    #[test]
    fn test_derive_session_id_deterministic() {
        let message = b"test message".to_vec();
        let participants = vec![1, 2, 3];
        let threshold = 2;

        let id1 = derive_session_id(&message, &participants, threshold);
        let id2 = derive_session_id(&message, &participants, threshold);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_derive_session_id_sorted_participants() {
        let message = b"test".to_vec();

        let id1 = derive_session_id(&message, &[1, 2, 3], 2);
        let id2 = derive_session_id(&message, &[3, 1, 2], 2);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_derive_session_id_different_params() {
        let message = b"test".to_vec();
        let participants = vec![1, 2, 3];

        let id1 = derive_session_id(&message, &participants, 2);
        let id2 = derive_session_id(&message, &participants, 3);
        assert_ne!(id1, id2);

        let id3 = derive_session_id(&message, &[1, 2], 2);
        assert_ne!(id1, id3);

        let id4 = derive_session_id(b"other", &participants, 2);
        assert_ne!(id1, id4);
    }

    #[test]
    fn test_session_id_mismatch_rejected() {
        let mut manager = SessionManager::new();
        let bad_session_id = [0u8; 32];

        let result = manager.create_session(bad_session_id, vec![], 2, vec![1, 2]);
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert!(err.to_string().contains("mismatch"));
    }

    #[test]
    fn test_nonce_consumption_tracking() {
        let store = Arc::new(MemoryNonceStore::new());
        let mut manager = SessionManager::new().with_nonce_store(store.clone());

        let message = vec![];
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);

        manager.record_nonce_consumption(&session_id).unwrap();
        assert!(manager.is_nonce_consumed(&session_id));

        let result = manager.create_session(session_id, message, 2, participants);
        assert!(matches!(result, Err(FrostNetError::NonceConsumed(_))));
    }

    #[test]
    fn test_nonce_consumption_blocks_get_or_create() {
        let store = Arc::new(MemoryNonceStore::new());
        let mut manager = SessionManager::new().with_nonce_store(store.clone());

        let message = vec![];
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);

        store.record(&session_id).unwrap();

        let result = manager.get_or_create_session(session_id, message, 2, participants);
        assert!(matches!(result, Err(FrostNetError::NonceConsumed(_))));
    }

    #[test]
    fn test_session_without_nonce_store() {
        let mut manager = SessionManager::new();
        let message = vec![];
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);

        assert!(!manager.is_nonce_consumed(&session_id));
        manager.record_nonce_consumption(&session_id).unwrap();

        manager
            .create_session(session_id, message, 2, participants)
            .unwrap();
    }

    #[test]
    fn test_session_rehydration_tracking() {
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);
        let session = NetworkSession::new(session_id, message, 2, participants);
        assert_eq!(session.rehydrations_used(), 0);
        assert_eq!(session.max_rehydrations(), 3);
        assert!(session.can_rehydrate());
    }

    #[test]
    fn test_session_cache_and_rehydrate() {
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);
        let session = NetworkSession::new(session_id, message.clone(), 2, participants.clone());
        let cached = session.to_cached_state().unwrap();

        assert_eq!(*cached.session_id(), session_id);

        let rehydrated = NetworkSession::from_cached_state(cached).unwrap();
        assert_eq!(*rehydrated.session_id(), session_id);
        assert_eq!(rehydrated.message(), message.as_slice());
        assert_eq!(rehydrated.threshold(), 2);
        assert_eq!(rehydrated.participants(), participants.as_slice());
        assert_eq!(rehydrated.rehydrations_used(), 1);
        assert!(rehydrated.can_rehydrate());
    }

    #[test]
    fn test_rehydration_limit_enforcement() {
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);
        let session =
            NetworkSession::new(session_id, message, 2, participants).with_max_rehydrations(2);

        let cached = session.to_cached_state().unwrap();
        let session = NetworkSession::from_cached_state(cached).unwrap();
        assert_eq!(session.rehydrations_used(), 1);

        let cached = session.to_cached_state().unwrap();
        let session = NetworkSession::from_cached_state(cached).unwrap();
        assert_eq!(session.rehydrations_used(), 2);
        assert!(!session.can_rehydrate());

        let cached = session.to_cached_state().unwrap();
        let result = NetworkSession::from_cached_state(cached);
        assert!(result.is_err());
    }

    #[test]
    fn test_session_manager_rehydration() {
        let mut manager = SessionManager::new().with_max_rehydrations(3);
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);

        manager
            .create_session(session_id, message, 2, participants)
            .unwrap();

        let cached = manager.cache_and_remove_session(&session_id).unwrap();
        assert!(cached.is_some());
        assert!(manager.get_session(&session_id).is_none());

        let cached = cached.unwrap();
        manager.rehydrate_session(cached).unwrap();
        let session = manager.get_session(&session_id).unwrap();
        assert_eq!(session.rehydrations_used(), 1);
    }

    #[test]
    fn test_cached_session_state_serialization() {
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);
        let mut session = NetworkSession::new(session_id, message.clone(), 2, participants);
        session.set_message_type("nostr-event".to_string());
        let cached = session.to_cached_state().unwrap();

        let json = serde_json::to_string(&cached).unwrap();
        let deserialized: CachedSessionState = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.session_id(), cached.session_id());
        let rehydrated = NetworkSession::from_cached_state(deserialized).unwrap();
        assert_eq!(*rehydrated.session_id(), session_id);
        assert_eq!(rehydrated.message(), message.as_slice());
        assert_eq!(rehydrated.message_type(), "nostr-event");
    }

    #[test]
    fn test_cached_state_defaults_empty_message_type() {
        // Cache state predating the message_type field deserializes with an
        // empty label rather than failing (serde default).
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);
        let session = NetworkSession::new(session_id, message, 2, participants);
        let cached = session.to_cached_state().unwrap();

        let mut value = serde_json::to_value(&cached).unwrap();
        value.as_object_mut().unwrap().remove("message_type");
        let legacy: CachedSessionState = serde_json::from_value(value).unwrap();
        assert_eq!(legacy.message_type, "");
    }

    #[test]
    fn test_expired_session_can_be_cached() {
        let mut manager = SessionManager::new().with_timeout(Duration::from_millis(1));
        let message = b"test".to_vec();
        let participants = vec![1, 2];
        let session_id = derive_session_id(&message, &participants, 2);

        manager
            .create_session(session_id, message, 2, participants)
            .unwrap();

        std::thread::sleep(Duration::from_millis(10));

        let session = manager.get_session(&session_id).unwrap();
        assert_eq!(session.state(), SessionState::Expired);

        let cached = manager.cache_and_remove_session(&session_id).unwrap();
        assert!(cached.is_some());
        assert!(manager.get_session(&session_id).is_none());
    }

    /// Abandoning is not completing. The distinction is invisible through
    /// `get_session` alone, since both remove the session, so it is asserted
    /// through the replay history: rewriting `abandon_all` as a loop over
    /// `complete_session` would remove the sessions just the same and push that
    /// many genuine ids out of a bounded, oldest-first history.
    #[test]
    fn abandoning_sessions_does_not_enter_them_in_the_replay_history() {
        let mut manager = SessionManager::new();
        let message = vec![7u8; 32];
        let participants = vec![1u16, 2u16];
        let id = derive_session_id(&message, &participants, 2);
        manager
            .create_session(id, message, 2, participants)
            .unwrap();

        let before = manager.completed_len();
        assert_eq!(manager.abandon_all(), 1);

        assert!(manager.get_session(&id).is_none(), "the session is gone");
        assert_eq!(
            manager.completed_len(),
            before,
            "an abandoned round must not be recorded as completed"
        );
        assert!(
            !manager.is_replay(&id),
            "and must not read back as a replay"
        );
    }
}
