// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::collections::HashSet;

use nostr_sdk::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const KFP_EVENT_KIND: u16 = 24242;
pub const KFP_VERSION: u8 = 2;
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 300;

pub const MAX_MESSAGE_SIZE: usize = 65536;
pub const MAX_COMMITMENT_SIZE: usize = 128;
/// Maximum number of pre-exchanged commitments in a single `NonceCommitment`.
pub const MAX_NONCE_COMMITMENTS: usize = 256;
pub const MAX_SIGNATURE_SHARE_SIZE: usize = 64;
pub const MAX_PARTICIPANTS: usize = 255;
/// Serialized length of a threshold-OPRF partial evaluation: a 32-byte identifier
/// scalar followed by a 33-byte compressed point (`keep_core::oprf::threshold`).
pub const OPRF_PARTIAL_LEN: usize = 65;
pub const MAX_NAME_LENGTH: usize = 256;
/// Most members' proofs one announce relays; a node in a larger group sends none.
pub const MAX_MEMBER_PROOFS: usize = 32;
/// Upper bound on a marshaled `TPMS_ATTEST` carried in a TPM quote evidence. A
/// real quote is well under 256 bytes; the cap rejects oversized blobs before
/// any parsing work.
pub const MAX_TPM_ATTEST_SIZE: usize = 1024;
/// Upper bound on the number of PCR values in a TPM quote evidence (a TPM bank
/// has 24 PCRs).
pub const MAX_TPM_PCR_VALUES: usize = 24;
pub const MAX_CAPABILITY_LENGTH: usize = 64;
/// Announced by nodes that apply a [`TaprootTweakPayload`] when signing. Only
/// peers announcing it are chosen for a tweaked session: a peer that predates the
/// field drops it and would sign untweaked, which no aggregate can use.
pub const CAPABILITY_TAPROOT_TWEAK: &str = "taproot-tweak";
/// Announced by nodes that resolve a request's `wallet_chain` and fold it into
/// the session salt, always alongside [`CAPABILITY_TAPROOT_TWEAK`]. Only peers
/// announcing it are chosen for a request naming a wallet chain: a peer that
/// predates the field fails the salt check and only logs it, so the requester
/// would wait out the round.
pub const CAPABILITY_WALLET_CHAIN: &str = "wallet-chain";
/// Announced by nodes that understand [`SignApprovalPendingPayload`]. A
/// co-signer sends one only to a requester announcing it, and gives such a
/// requester's round up to the longer approval cap.
pub const CAPABILITY_APPROVAL_PENDING: &str = "approval-pending";
pub const MAX_CAPABILITIES: usize = 32;
pub const MAX_ERROR_CODE_LENGTH: usize = 64;
pub const MAX_ERROR_MESSAGE_LENGTH: usize = 1024;
pub const MAX_MESSAGE_TYPE_LENGTH: usize = 64;
/// Canonical `message_type` label for a Nostr event id signing request. Shared
/// across crates so every producer (nip46, mobile, CLI) and every consumer
/// (signing hooks) agree on one spelling for the same domain.
pub const MSG_TYPE_NOSTR_EVENT: &str = "nostr-event";
/// Canonical `message_type` label for a Bitcoin taproot key-spend sighash
/// signing request. Paired with a [`crate::BitcoinSighashPayload`] structured
/// payload the responder recomputes and matches against the 32-byte digest.
pub const MSG_TYPE_BITCOIN_SIGHASH: &str = "bitcoin-sighash";
/// Canonical `message_type` label for an unstructured 32-byte digest. Refused
/// by [`crate::RefuseRawSignatureHooks`].
pub const MSG_TYPE_RAW: &str = "raw";
/// Upper bound on the structured payload attached to a [`SignRequestPayload`].
/// Sized to accommodate a Bitcoin PSBT (up to [`MAX_PSBT_SIZE`]) plus wire
/// overhead; any request exceeding this is refused at protocol validation.
pub const MAX_STRUCTURED_PAYLOAD_SIZE: usize = MAX_PSBT_SIZE + 4096;
pub const MAX_RECOVERY_TIERS: usize = 10;
pub const MAX_KEYS_PER_TIER: usize = 20;
pub const MIN_XPUB_LENGTH: usize = 111;
pub const MAX_XPUB_LENGTH: usize = 256;
pub const MAX_FINGERPRINT_LENGTH: usize = 8;
pub const DESCRIPTOR_SESSION_TIMEOUT_SECS: u64 = 600;
pub const DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS: u64 = 86400;
pub const DESCRIPTOR_ACK_TIMEOUT_SECS: u64 = 60;
pub const DESCRIPTOR_CONTRIBUTION_TIMEOUT_SECS: u64 = 300;
pub const DESCRIPTOR_FINALIZE_TIMEOUT_SECS: u64 = 120;
pub const DESCRIPTOR_ACK_PHASE_TIMEOUT_SECS: u64 = 120;
pub const MAX_DESCRIPTOR_LENGTH: usize = 4096;
pub const MAX_NACK_REASON_LENGTH: usize = 1024;
pub const MAX_RECOVERY_XPUBS: usize = 20;
pub const MAX_XPUB_LABEL_LENGTH: usize = 64;
pub const MAX_KEY_PROOF_PSBT_SIZE: usize = 512;
pub const MAX_PSBT_SIZE: usize = 32768;
pub const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";
pub const MAX_PSBT_INPUTS: usize = 256;
pub const MAX_PSBT_OUTPUTS: usize = 256;
pub const MAX_PSBT_ADDRESS_LENGTH: usize = 128;
pub const PSBT_SESSION_TIMEOUT_SECS: u64 = 600;
pub const PSBT_SESSION_MAX_TIMEOUT_SECS: u64 = 86400;
pub const PSBT_SIGNING_PHASE_TIMEOUT_SECS: u64 = 300;
pub const PSBT_FINALIZE_PHASE_TIMEOUT_SECS: u64 = 120;
/// Window from session creation during which the proposer expects the first
/// signer to respond. Once exceeded in the `Proposed` state the session is
/// treated as timed out in the propose/ack phase (distinct from signing,
/// which is measured from `first_sig_at`).
pub const PSBT_PROPOSE_ACK_PHASE_TIMEOUT_SECS: u64 = 300;
pub const VALID_XPUB_PREFIXES: &[&str] = &["xpub", "tpub", "Vpub", "Upub"];
pub const VALID_NETWORKS: &[&str] = &["bitcoin", "testnet", "signet", "regtest"];

pub(crate) const MAX_FUTURE_SKEW_SECS: u64 = 30;

fn within_replay_window(created_at: u64, window_secs: u64) -> bool {
    let now = Timestamp::now().as_secs();
    let min_valid = now.saturating_sub(window_secs);
    let max_valid = now.saturating_add(MAX_FUTURE_SKEW_SECS);
    created_at >= min_valid && created_at <= max_valid
}

pub(crate) fn is_valid_xpub(xpub: &str) -> bool {
    xpub.len() >= MIN_XPUB_LENGTH
        && xpub.len() <= MAX_XPUB_LENGTH
        && VALID_XPUB_PREFIXES.iter().any(|pfx| xpub.starts_with(pfx))
}

pub(crate) fn is_valid_fingerprint(fp: &str) -> bool {
    // Canonical form is exactly 8 lowercase hex characters. Enforcing the
    // case at the protocol boundary keeps downstream equality checks
    // case-sensitive without surprises (CLI already lowercases).
    fp.len() == MAX_FINGERPRINT_LENGTH
        && fp
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KfpMessage {
    Announce(AnnouncePayload),
    SignRequest(SignRequestPayload),
    NonceCommitment(NonceCommitmentPayload),
    Commitment(CommitmentPayload),
    SignatureShare(SignatureSharePayload),
    SignatureComplete(SignatureCompletePayload),
    SignApprovalPending(SignApprovalPendingPayload),
    EcdhRequest(EcdhRequestPayload),
    EcdhShare(EcdhSharePayload),
    EcdhComplete(EcdhCompletePayload),
    OprfEvalRequest(OprfEvalRequestPayload),
    OprfEvalShare(OprfEvalSharePayload),
    OprfEnroll(OprfEnrollPayload),
    OprfEnrollAck(OprfEnrollAckPayload),
    RefreshRequest(RefreshRequestPayload),
    RefreshRound1(RefreshRound1Payload),
    RefreshRound2(RefreshRound2Payload),
    RefreshComplete(RefreshCompletePayload),
    DescriptorPropose(DescriptorProposePayload),
    DescriptorContribute(DescriptorContributePayload),
    DescriptorFinalize(DescriptorFinalizePayload),
    DescriptorAck(DescriptorAckPayload),
    DescriptorNack(DescriptorNackPayload),
    DescriptorMigrate(DescriptorMigratePayload),
    XpubAnnounce(XpubAnnouncePayload),
    DuressBeacon(DuressBeaconPayload),
    PsbtPropose(PsbtProposePayload),
    PsbtSign(PsbtSignPayload),
    PsbtFinalize(PsbtFinalizePayload),
    PsbtAbort(PsbtAbortPayload),
    Ping(PingPayload),
    Pong(PongPayload),
    Error(ErrorPayload),
}

impl KfpMessage {
    pub fn message_type(&self) -> &'static str {
        match self {
            KfpMessage::Announce(_) => "announce",
            KfpMessage::SignRequest(_) => "sign_request",
            KfpMessage::NonceCommitment(_) => "nonce_commitment",
            KfpMessage::Commitment(_) => "commitment",
            KfpMessage::SignatureShare(_) => "signature_share",
            KfpMessage::SignatureComplete(_) => "signature_complete",
            KfpMessage::SignApprovalPending(_) => "sign_approval_pending",
            KfpMessage::EcdhRequest(_) => "ecdh_request",
            KfpMessage::EcdhShare(_) => "ecdh_share",
            KfpMessage::EcdhComplete(_) => "ecdh_complete",
            KfpMessage::OprfEvalRequest(_) => "oprf_eval_request",
            KfpMessage::OprfEvalShare(_) => "oprf_eval_share",
            KfpMessage::OprfEnroll(_) => "oprf_enroll",
            KfpMessage::OprfEnrollAck(_) => "oprf_enroll_ack",
            KfpMessage::RefreshRequest(_) => "refresh_request",
            KfpMessage::RefreshRound1(_) => "refresh_round1",
            KfpMessage::RefreshRound2(_) => "refresh_round2",
            KfpMessage::RefreshComplete(_) => "refresh_complete",
            KfpMessage::DescriptorPropose(_) => "descriptor_propose",
            KfpMessage::DescriptorContribute(_) => "descriptor_contribute",
            KfpMessage::DescriptorFinalize(_) => "descriptor_finalize",
            KfpMessage::DescriptorAck(_) => "descriptor_ack",
            KfpMessage::DescriptorNack(_) => "descriptor_nack",
            KfpMessage::DescriptorMigrate(_) => "descriptor_migrate",
            KfpMessage::XpubAnnounce(_) => "xpub_announce",
            KfpMessage::DuressBeacon(_) => "duress_beacon",
            KfpMessage::PsbtPropose(_) => "psbt_propose",
            KfpMessage::PsbtSign(_) => "psbt_sign",
            KfpMessage::PsbtFinalize(_) => "psbt_finalize",
            KfpMessage::PsbtAbort(_) => "psbt_abort",
            KfpMessage::Ping(_) => "ping",
            KfpMessage::Pong(_) => "pong",
            KfpMessage::Error(_) => "error",
        }
    }

    pub fn session_id(&self) -> Option<&[u8; 32]> {
        match self {
            KfpMessage::SignRequest(p) => Some(&p.session_id),
            KfpMessage::Commitment(p) => Some(&p.session_id),
            KfpMessage::SignatureShare(p) => Some(&p.session_id),
            KfpMessage::SignatureComplete(p) => Some(&p.session_id),
            KfpMessage::SignApprovalPending(p) => Some(&p.session_id),
            KfpMessage::EcdhRequest(p) => Some(&p.session_id),
            KfpMessage::EcdhShare(p) => Some(&p.session_id),
            KfpMessage::EcdhComplete(p) => Some(&p.session_id),
            KfpMessage::OprfEvalRequest(p) => Some(&p.session_id),
            KfpMessage::OprfEvalShare(p) => Some(&p.session_id),
            KfpMessage::OprfEnroll(p) => Some(&p.session_id),
            KfpMessage::OprfEnrollAck(p) => Some(&p.session_id),
            KfpMessage::RefreshRequest(p) => Some(&p.session_id),
            KfpMessage::RefreshRound1(p) => Some(&p.session_id),
            KfpMessage::RefreshRound2(p) => Some(&p.session_id),
            KfpMessage::RefreshComplete(p) => Some(&p.session_id),
            KfpMessage::DescriptorPropose(p) => Some(&p.session_id),
            KfpMessage::DescriptorContribute(p) => Some(&p.session_id),
            KfpMessage::DescriptorFinalize(p) => Some(&p.session_id),
            KfpMessage::DescriptorAck(p) => Some(&p.session_id),
            KfpMessage::DescriptorNack(p) => Some(&p.session_id),
            KfpMessage::DescriptorMigrate(p) => Some(&p.session_id),
            KfpMessage::PsbtPropose(p) => Some(&p.session_id),
            KfpMessage::PsbtSign(p) => Some(&p.session_id),
            KfpMessage::PsbtFinalize(p) => Some(&p.session_id),
            KfpMessage::PsbtAbort(p) => Some(&p.session_id),
            KfpMessage::Error(p) => p.session_id.as_ref(),
            _ => None,
        }
    }

    pub fn group_pubkey(&self) -> Option<&[u8; 32]> {
        match self {
            KfpMessage::Announce(p) => Some(&p.group_pubkey),
            KfpMessage::SignRequest(p) => Some(&p.group_pubkey),
            KfpMessage::NonceCommitment(p) => Some(&p.group_pubkey),
            KfpMessage::EcdhRequest(p) => Some(&p.group_pubkey),
            KfpMessage::OprfEvalRequest(p) => Some(&p.group_pubkey),
            KfpMessage::OprfEnroll(p) => Some(&p.group_pubkey),
            KfpMessage::RefreshRequest(p) => Some(&p.group_pubkey),
            KfpMessage::DescriptorPropose(p) => Some(&p.group_pubkey),
            KfpMessage::DescriptorContribute(p) => Some(&p.group_pubkey),
            KfpMessage::DescriptorFinalize(p) => Some(&p.group_pubkey),
            KfpMessage::DescriptorAck(p) => Some(&p.group_pubkey),
            KfpMessage::DescriptorNack(p) => Some(&p.group_pubkey),
            KfpMessage::DescriptorMigrate(p) => Some(&p.group_pubkey),
            KfpMessage::XpubAnnounce(p) => Some(&p.group_pubkey),
            KfpMessage::DuressBeacon(p) => Some(&p.group_pubkey),
            KfpMessage::PsbtPropose(p) => Some(&p.group_pubkey),
            KfpMessage::PsbtSign(p) => Some(&p.group_pubkey),
            KfpMessage::PsbtFinalize(p) => Some(&p.group_pubkey),
            KfpMessage::PsbtAbort(p) => Some(&p.group_pubkey),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        use serde::de::Error;
        let msg: Self = serde_json::from_str(json)?;
        msg.validate().map_err(serde_json::Error::custom)?;
        Ok(msg)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            KfpMessage::Announce(p) => validate_announce(p),
            KfpMessage::SignRequest(p) => validate_sign_request(p),
            KfpMessage::NonceCommitment(p) => validate_nonce_commitment(p),
            KfpMessage::Commitment(p) => validate_commitment(p),
            KfpMessage::SignatureShare(p) => validate_signature_share(p),
            KfpMessage::SignApprovalPending(p) => validate_sign_approval_pending(p),
            KfpMessage::Error(p) => validate_error(p),
            KfpMessage::EcdhRequest(p) => validate_ecdh_request(p),
            KfpMessage::EcdhShare(p) => validate_ecdh_share(p),
            KfpMessage::EcdhComplete(p) => validate_ecdh_complete(p),
            KfpMessage::OprfEvalRequest(p) => validate_oprf_eval_request(p),
            KfpMessage::OprfEvalShare(p) => validate_oprf_eval_share(p),
            KfpMessage::OprfEnroll(p) => validate_oprf_enroll(p),
            KfpMessage::OprfEnrollAck(p) => validate_oprf_enroll_ack(p),
            KfpMessage::RefreshRequest(p) => validate_refresh_request(p),
            KfpMessage::RefreshRound1(p) => validate_refresh_round1(p),
            KfpMessage::RefreshRound2(p) => validate_refresh_round2(p),
            KfpMessage::RefreshComplete(p) => validate_refresh_complete(p),
            KfpMessage::DescriptorPropose(p) => validate_descriptor_propose(p),
            KfpMessage::DescriptorContribute(p) => validate_descriptor_contribute(p),
            KfpMessage::DescriptorFinalize(p) => validate_descriptor_finalize(p),
            KfpMessage::DescriptorAck(p) => validate_descriptor_ack(p),
            KfpMessage::DescriptorNack(p) => validate_descriptor_nack(p),
            KfpMessage::DescriptorMigrate(p) => validate_descriptor_migrate(p),
            KfpMessage::PsbtPropose(p) => validate_psbt_propose(p),
            KfpMessage::PsbtSign(p) => validate_psbt_sign(p),
            KfpMessage::PsbtFinalize(p) => validate_psbt_finalize(p),
            KfpMessage::PsbtAbort(p) => validate_psbt_abort(p),
            KfpMessage::XpubAnnounce(p) => validate_xpub_announce(p),
            _ => Ok(()),
        }
    }
}

fn validate_announce(p: &AnnouncePayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    if let Some(ref name) = p.name {
        if name.len() > MAX_NAME_LENGTH {
            return Err("Name exceeds maximum length");
        }
    }
    if p.capabilities.len() > MAX_CAPABILITIES {
        return Err("Too many capabilities");
    }
    if p.member_proofs.len() > MAX_MEMBER_PROOFS {
        return Err("Too many member proofs");
    }
    for cap in &p.capabilities {
        if cap.len() > MAX_CAPABILITY_LENGTH {
            return Err("Capability string exceeds maximum length");
        }
    }
    if let Some(ref tpm) = p.tpm_attestation {
        if tpm.attest.is_empty() || tpm.attest.len() > MAX_TPM_ATTEST_SIZE {
            return Err("TPM attest exceeds maximum size");
        }
        if tpm.signature.len() != 64 {
            return Err("TPM signature must be 64 bytes");
        }
        if tpm.ak_sec1.len() != 65 || tpm.ak_sec1[0] != 0x04 {
            return Err("TPM AK must be a 65-byte uncompressed SEC1 point");
        }
        if tpm.pcr_values.is_empty() || tpm.pcr_values.len() > MAX_TPM_PCR_VALUES {
            return Err("TPM PCR value count out of range");
        }
        // Validate each PCR value's hex shape with the same fail-closed decoder the
        // appraisal uses, so the wire validator and verifier cannot diverge.
        crate::tpm_quote::decode_pcr_values(&tpm.pcr_values)?;
    }
    Ok(())
}

fn validate_sign_request(p: &SignRequestPayload) -> Result<(), &'static str> {
    if p.message.len() > MAX_MESSAGE_SIZE {
        return Err("Message exceeds maximum size");
    }
    if p.message_type.len() > MAX_MESSAGE_TYPE_LENGTH {
        return Err("Message type exceeds maximum length");
    }
    if let Some(sp) = p.structured_payload.as_ref() {
        if sp.len() > MAX_STRUCTURED_PAYLOAD_SIZE {
            return Err("Structured payload exceeds maximum size");
        }
    }
    if p.derivation_path.len() > MAX_DERIVATION_PATH_DEPTH {
        return Err("Derivation path exceeds maximum depth");
    }
    if p.derivation_path
        .iter()
        .any(|&i| i >= BIP32_HARDENED_INDEX_START)
    {
        return Err("Derivation path contains a hardened index; \
                         only unhardened indexes are meaningful for FROST groups");
    }
    if p.taproot_tweak.is_some()
        && (p.message_type != MSG_TYPE_BITCOIN_SIGHASH || p.structured_payload.is_none())
    {
        return Err("A taproot tweak needs a bitcoin-sighash request with its PSBT payload");
    }
    if p.wallet_chain.is_some() && p.derivation_path.is_empty() {
        return Err("A wallet chain needs a derivation path to derive under it");
    }
    if p.participants.len() > MAX_PARTICIPANTS {
        return Err("Participants list exceeds maximum size");
    }
    let mut distinct = HashSet::new();
    if p.participants
        .iter()
        .any(|&i| i == 0 || !distinct.insert(i))
    {
        return Err("Participants must be distinct nonzero share indices");
    }
    if p.nonce_refs.len() > MAX_PARTICIPANTS {
        return Err("Nonce refs exceed maximum size");
    }
    if !p.nonce_refs.is_empty() {
        if p.nonce_refs.len() != p.participants.len() {
            return Err("Nonce refs must cover all participants");
        }
        let expected: HashSet<u16> = p.participants.iter().copied().collect();
        let mut seen_refs: HashSet<u16> = HashSet::new();
        // An all-zero `nonce_id` is the sentinel marking the
        // requester's own commitment (echo-only, never consumed).
        // Exactly one ref must carry it.
        let mut sentinel_refs = 0usize;
        for nref in &p.nonce_refs {
            if nref.commitment.len() > MAX_COMMITMENT_SIZE {
                return Err("Nonce ref commitment exceeds maximum size");
            }
            if !seen_refs.insert(nref.share_index) {
                return Err("Duplicate share_index in nonce_refs");
            }
            if !expected.contains(&nref.share_index) {
                return Err("Nonce ref share_index not in participants");
            }
            if nref.nonce_id == [0u8; 32] {
                sentinel_refs += 1;
            }
        }
        if seen_refs != expected {
            return Err("Nonce refs must match participant share indices");
        }
        if sentinel_refs != 1 {
            return Err("Nonce refs must contain exactly one sentinel");
        }
    }
    Ok(())
}

fn validate_nonce_commitment(p: &NonceCommitmentPayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    if p.commitments.len() > MAX_NONCE_COMMITMENTS {
        return Err("Too many nonce commitments");
    }
    for c in &p.commitments {
        if c.commitment.len() > MAX_COMMITMENT_SIZE {
            return Err("Commitment exceeds maximum size");
        }
    }
    Ok(())
}

fn validate_commitment(p: &CommitmentPayload) -> Result<(), &'static str> {
    if p.commitment.len() > MAX_COMMITMENT_SIZE {
        return Err("Commitment exceeds maximum size");
    }
    Ok(())
}

fn validate_signature_share(p: &SignatureSharePayload) -> Result<(), &'static str> {
    if p.signature_share.len() > MAX_SIGNATURE_SHARE_SIZE {
        return Err("Signature share exceeds maximum size");
    }
    Ok(())
}

fn validate_sign_approval_pending(p: &SignApprovalPendingPayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    Ok(())
}

fn validate_error(p: &ErrorPayload) -> Result<(), &'static str> {
    if p.code.len() > MAX_ERROR_CODE_LENGTH {
        return Err("Error code exceeds maximum length");
    }
    if p.message.len() > MAX_ERROR_MESSAGE_LENGTH {
        return Err("Error message exceeds maximum length");
    }
    Ok(())
}

fn validate_ecdh_request(p: &EcdhRequestPayload) -> Result<(), &'static str> {
    if p.participants.len() > MAX_PARTICIPANTS {
        return Err("Participants list exceeds maximum size");
    }
    Ok(())
}

fn validate_ecdh_share(p: &EcdhSharePayload) -> Result<(), &'static str> {
    if p.partial_point.len() != 33 {
        return Err("Invalid partial point size");
    }
    Ok(())
}

fn validate_ecdh_complete(p: &EcdhCompletePayload) -> Result<(), &'static str> {
    if p.shared_secret.len() != 32 {
        return Err("Invalid shared secret size");
    }
    Ok(())
}

fn validate_oprf_eval_request(p: &OprfEvalRequestPayload) -> Result<(), &'static str> {
    if p.participants.is_empty() {
        return Err("Participants list must not be empty");
    }
    if p.participants.len() > MAX_PARTICIPANTS {
        return Err("Participants list exceeds maximum size");
    }
    if p.requester_share_index == 0 {
        return Err("requester_share_index must be non-zero");
    }
    Ok(())
}

fn validate_oprf_eval_share(p: &OprfEvalSharePayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    // Wire layout of an OPRF partial: 32-byte identifier scalar plus a
    // 33-byte compressed point (see keep_core::oprf::threshold).
    if p.partial.len() != OPRF_PARTIAL_LEN {
        return Err("Invalid OPRF partial size");
    }
    Ok(())
}

fn validate_oprf_enroll(p: &OprfEnrollPayload) -> Result<(), &'static str> {
    // The secret share is exactly the serialized key-share length.
    if p.share.len() != keep_core::oprf::threshold::KEY_SHARE_LEN {
        return Err("Invalid OPRF key share size");
    }
    if p.dealer_index == 0 {
        return Err("dealer_index must be non-zero");
    }
    if p.target_index == 0 {
        return Err("target_index must be non-zero");
    }
    if p.threshold < 2 {
        return Err("threshold must be at least 2");
    }
    if p.threshold > p.total {
        return Err("threshold must not exceed total");
    }
    if p.total as usize > MAX_PARTICIPANTS {
        return Err("total exceeds maximum participants");
    }
    Ok(())
}

fn validate_oprf_enroll_ack(p: &OprfEnrollAckPayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    Ok(())
}

fn validate_refresh_request(p: &RefreshRequestPayload) -> Result<(), &'static str> {
    if p.participants.len() > MAX_PARTICIPANTS {
        return Err("Participants list exceeds maximum size");
    }
    if p.participants.len() < 2 {
        return Err("Refresh requires at least 2 participants");
    }
    if p.participants.contains(&0) {
        return Err("Participant index must be non-zero");
    }
    let unique: std::collections::HashSet<_> = p.participants.iter().collect();
    if unique.len() != p.participants.len() {
        return Err("Duplicate participant indices");
    }
    Ok(())
}

fn validate_refresh_round1(p: &RefreshRound1Payload) -> Result<(), &'static str> {
    if p.package.is_empty() {
        return Err("Package must not be empty");
    }
    if p.package.len() > MAX_MESSAGE_SIZE {
        return Err("Round1 package exceeds maximum size");
    }
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    Ok(())
}

fn validate_refresh_round2(p: &RefreshRound2Payload) -> Result<(), &'static str> {
    if p.package.is_empty() {
        return Err("Package must not be empty");
    }
    if p.package.len() > MAX_MESSAGE_SIZE {
        return Err("Round2 package exceeds maximum size");
    }
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    if p.target_index == 0 {
        return Err("target_index must be non-zero");
    }
    if p.share_index == p.target_index {
        return Err("share_index must differ from target_index");
    }
    Ok(())
}

fn validate_refresh_complete(p: &RefreshCompletePayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    Ok(())
}

fn validate_descriptor_propose(p: &DescriptorProposePayload) -> Result<(), &'static str> {
    if let Some(t) = p.timeout_secs {
        if t == 0 {
            return Err("timeout_secs must be greater than zero");
        }
        if t > DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS {
            return Err("timeout_secs exceeds maximum allowed value");
        }
    }
    if !VALID_NETWORKS.contains(&p.network.as_str()) {
        return Err("Invalid network value");
    }
    if !is_valid_xpub(&p.initiator_xpub) {
        return Err("Invalid initiator xpub");
    }
    if !is_valid_fingerprint(&p.initiator_fingerprint) {
        return Err("Initiator fingerprint must be exactly 8 hex characters");
    }
    if p.policy.version == 0 {
        return Err("Policy version must be >= 1");
    }
    if p.policy.recovery_tiers.is_empty() {
        return Err("Policy must have at least one recovery tier");
    }
    if p.policy.recovery_tiers.len() > MAX_RECOVERY_TIERS {
        return Err("Too many recovery tiers");
    }
    for tier in &p.policy.recovery_tiers {
        if tier.key_slots.len() > MAX_KEYS_PER_TIER {
            return Err("Too many keys in tier");
        }
        if tier.threshold == 0 {
            return Err("Tier threshold must be non-zero");
        }
        if tier.timelock_months == 0 {
            return Err("Tier timelock must be non-zero");
        }
        if tier.threshold as usize > tier.key_slots.len() {
            return Err("Tier threshold exceeds number of key slots");
        }
        for slot in &tier.key_slots {
            match slot {
                KeySlot::Participant { share_index } => {
                    if *share_index == 0 {
                        return Err("Participant share_index must be non-zero");
                    }
                }
                KeySlot::External { xpub, fingerprint } => {
                    if !is_valid_xpub(xpub) {
                        return Err("Invalid external xpub");
                    }
                    if !is_valid_fingerprint(fingerprint) {
                        return Err("External fingerprint must be exactly 8 hex characters");
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_descriptor_contribute(p: &DescriptorContributePayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    if !is_valid_xpub(&p.account_xpub) {
        return Err("Invalid account xpub");
    }
    if !is_valid_fingerprint(&p.fingerprint) {
        return Err("Fingerprint must be exactly 8 hex characters");
    }
    Ok(())
}

fn validate_descriptor_finalize(p: &DescriptorFinalizePayload) -> Result<(), &'static str> {
    if p.external_descriptor.is_empty() {
        return Err("External descriptor cannot be empty");
    }
    if p.internal_descriptor.is_empty() {
        return Err("Internal descriptor cannot be empty");
    }
    if p.external_descriptor.len() > MAX_DESCRIPTOR_LENGTH {
        return Err("External descriptor exceeds maximum length");
    }
    if p.internal_descriptor.len() > MAX_DESCRIPTOR_LENGTH {
        return Err("Internal descriptor exceeds maximum length");
    }
    if p.contributions.len() > MAX_PARTICIPANTS {
        return Err("Too many contributions in finalize payload");
    }
    for (&idx, contrib) in &p.contributions {
        if idx == 0 {
            return Err("Invalid contribution index");
        }
        if idx as usize > MAX_PARTICIPANTS {
            return Err("Contribution index exceeds maximum");
        }
        if !is_valid_xpub(&contrib.account_xpub) {
            return Err("Invalid contribution xpub");
        }
        if !is_valid_fingerprint(&contrib.fingerprint) {
            return Err("Contribution fingerprint must be exactly 8 hex characters");
        }
    }
    Ok(())
}

fn validate_descriptor_ack(p: &DescriptorAckPayload) -> Result<(), &'static str> {
    if p.key_proof_psbt.is_empty() {
        return Err("key_proof_psbt must not be empty");
    }
    if p.key_proof_psbt.len() > MAX_KEY_PROOF_PSBT_SIZE {
        return Err("key_proof_psbt exceeds maximum size");
    }
    Ok(())
}

fn validate_descriptor_nack(p: &DescriptorNackPayload) -> Result<(), &'static str> {
    if p.reason.is_empty() {
        return Err("Nack reason must not be empty");
    }
    if p.reason.len() > MAX_NACK_REASON_LENGTH {
        return Err("Nack reason exceeds maximum length");
    }
    Ok(())
}

fn validate_descriptor_migrate(p: &DescriptorMigratePayload) -> Result<(), &'static str> {
    p.validate()?;
    Ok(())
}

fn validate_psbt_propose(p: &PsbtProposePayload) -> Result<(), &'static str> {
    if p.psbt.is_empty() {
        return Err("PSBT must not be empty");
    }
    if !p.psbt.starts_with(PSBT_MAGIC) {
        return Err("PSBT must start with the PSBT magic bytes");
    }
    if p.psbt.len() > MAX_PSBT_SIZE {
        return Err("PSBT exceeds maximum size");
    }
    if (p.tier_index as usize) >= MAX_RECOVERY_TIERS {
        return Err("tier_index exceeds maximum recovery tiers");
    }
    if let Some(t) = p.timeout_secs {
        if t == 0 {
            return Err("timeout_secs must be greater than zero");
        }
        if t > PSBT_SESSION_MAX_TIMEOUT_SECS {
            return Err("timeout_secs exceeds maximum allowed value");
        }
    }
    if p.expected_signers.is_empty() && p.expected_fingerprints.is_empty() {
        return Err("Must specify at least one expected signer");
    }
    if p.expected_signers.len() > MAX_PARTICIPANTS {
        return Err("Too many expected signers");
    }
    if p.expected_fingerprints.len() > MAX_PARTICIPANTS {
        return Err("Too many expected fingerprints");
    }
    if p.required_threshold == 0 {
        return Err("required_threshold must be non-zero");
    }
    let total_signers = p
        .expected_signers
        .len()
        .saturating_add(p.expected_fingerprints.len());
    if p.required_threshold as usize > total_signers {
        return Err("required_threshold exceeds total expected signers");
    }
    let mut seen_shares: HashSet<u16> = HashSet::new();
    for idx in &p.expected_signers {
        if *idx == 0 {
            return Err("expected_signers share index must be non-zero");
        }
        if !seen_shares.insert(*idx) {
            return Err("Duplicate share index in expected_signers");
        }
    }
    let mut seen_fps: HashSet<&String> = HashSet::new();
    for fp in &p.expected_fingerprints {
        if !is_valid_fingerprint(fp) {
            return Err("expected_fingerprint must be exactly 8 hex characters");
        }
        if !seen_fps.insert(fp) {
            return Err("Duplicate fingerprint in expected_fingerprints");
        }
    }
    if p.inputs.len() > MAX_PSBT_INPUTS {
        return Err("Too many PSBT inputs");
    }
    if p.outputs.len() > MAX_PSBT_OUTPUTS {
        return Err("Too many PSBT outputs");
    }
    for input in &p.inputs {
        if let Some(addr) = &input.address {
            if addr.len() > MAX_PSBT_ADDRESS_LENGTH {
                return Err("PSBT input address exceeds maximum length");
            }
        }
    }
    for output in &p.outputs {
        if let Some(addr) = &output.address {
            if addr.len() > MAX_PSBT_ADDRESS_LENGTH {
                return Err("PSBT output address exceeds maximum length");
            }
        }
    }
    Ok(())
}

fn validate_psbt_sign(p: &PsbtSignPayload) -> Result<(), &'static str> {
    if p.psbt.is_empty() {
        return Err("PSBT must not be empty");
    }
    if !p.psbt.starts_with(PSBT_MAGIC) {
        return Err("PSBT must start with the PSBT magic bytes");
    }
    if p.psbt.len() > MAX_PSBT_SIZE {
        return Err("PSBT exceeds maximum size");
    }
    if let Some(fp) = &p.signer_fingerprint {
        if !is_valid_fingerprint(fp) {
            return Err("signer_fingerprint must be exactly 8 hex characters");
        }
    }
    if p.signer_fingerprint.is_none() && p.signer_share_index.is_none() {
        return Err("PsbtSign must specify signer identity");
    }
    if p.signer_fingerprint.is_some() && p.signer_share_index.is_some() {
        return Err("PsbtSign must not specify both signer_share_index and signer_fingerprint");
    }
    if let Some(si) = p.signer_share_index {
        if si == 0 {
            return Err("signer_share_index must be non-zero");
        }
    }
    Ok(())
}

fn validate_psbt_finalize(p: &PsbtFinalizePayload) -> Result<(), &'static str> {
    if p.psbt.is_empty() {
        return Err("PSBT must not be empty");
    }
    if !p.psbt.starts_with(PSBT_MAGIC) {
        return Err("PSBT must start with the PSBT magic bytes");
    }
    if p.psbt.len() > MAX_PSBT_SIZE {
        return Err("PSBT exceeds maximum size");
    }
    if p.final_tx.is_some() != p.txid.is_some() {
        return Err("final_tx and txid must both be present or both absent");
    }
    if let Some(tx) = &p.final_tx {
        if tx.is_empty() {
            return Err("final_tx, if present, must not be empty");
        }
        if tx.len() > MAX_PSBT_SIZE {
            return Err("final_tx exceeds maximum size");
        }
    }
    Ok(())
}

fn validate_psbt_abort(p: &PsbtAbortPayload) -> Result<(), &'static str> {
    if p.reason.is_empty() {
        return Err("Abort reason must not be empty");
    }
    if p.reason.len() > MAX_NACK_REASON_LENGTH {
        return Err("Abort reason exceeds maximum length");
    }
    Ok(())
}

fn validate_xpub_announce(p: &XpubAnnouncePayload) -> Result<(), &'static str> {
    if p.share_index == 0 {
        return Err("share_index must be non-zero");
    }
    if p.recovery_xpubs.len() > MAX_RECOVERY_XPUBS {
        return Err("Too many recovery xpubs");
    }
    if p.recovery_xpubs.is_empty() {
        return Err("Recovery xpubs must not be empty");
    }
    let mut seen_xpubs = HashSet::with_capacity(p.recovery_xpubs.len());
    for xpub in &p.recovery_xpubs {
        if xpub.xpub.len() < MIN_XPUB_LENGTH {
            return Err("Recovery xpub too short");
        }
        if xpub.xpub.len() > MAX_XPUB_LENGTH {
            return Err("Recovery xpub exceeds maximum length");
        }
        if !VALID_XPUB_PREFIXES
            .iter()
            .any(|pfx| xpub.xpub.starts_with(pfx))
        {
            return Err("Recovery xpub has invalid prefix");
        }
        if !seen_xpubs.insert(&xpub.xpub) {
            return Err("Duplicate recovery xpub");
        }
        // rust-bitcoin only parses standard BIP32 version bytes
        // (xpub/tpub); SLIP-132 Vpub/Upub keys are validated by
        // prefix+length above and accepted by the descriptor flow.
        if (xpub.xpub.starts_with("xpub") || xpub.xpub.starts_with("tpub"))
            && xpub.xpub.parse::<bitcoin::bip32::Xpub>().is_err()
        {
            return Err("Recovery xpub is not a valid extended public key");
        }
        if !is_valid_fingerprint(&xpub.fingerprint) {
            return Err("Recovery fingerprint must be exactly 8 lowercase hex characters");
        }
        if let Some(ref label) = xpub.label {
            if label.is_empty() {
                return Err("Recovery xpub label cannot be empty");
            }
            if label.len() > MAX_XPUB_LABEL_LENGTH {
                return Err("Recovery xpub label exceeds maximum length");
            }
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AnnouncePayload {
    pub version: u8,
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub share_index: u16,
    #[serde(with = "hex_bytes_33")]
    pub verifying_share: [u8; 33],
    #[serde(with = "hex_bytes_64")]
    pub proof_signature: [u8; 64],
    pub timestamp: u64,
    pub capabilities: Vec<String>,
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<EnclaveAttestation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpm_attestation: Option<TpmQuoteEvidence>,
    /// Other members' announce proofs, relayed by a node that knows the group's
    /// verifying shares, so a member whose share lacks them can learn the whole
    /// set from this one announce.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_proofs: Vec<MemberProof>,
}

/// One member's announce proof as that member published it: a signature by its
/// verifying share over the group, its index and its transport key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MemberProof {
    pub share_index: u16,
    #[serde(with = "hex_bytes_33")]
    pub verifying_share: [u8; 33],
    #[serde(with = "hex_bytes")]
    pub transport_pubkey: [u8; 32],
    pub timestamp: u64,
    #[serde(with = "hex_bytes_64")]
    pub proof_signature: [u8; 64],
}

/// TPM 2.0 quote attestation evidence, the parallel to [`EnclaveAttestation`]
/// for nodes whose measured-boot state is rooted in a TPM rather than an AWS
/// Nitro enclave. Verified by [`crate::tpm_quote::verify_quote`] against a
/// TOFU-pinned AK and pinned reference PCRs.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TpmQuoteEvidence {
    /// Marshaled `TPMS_ATTEST` (the bytes the TPM signed).
    #[serde(with = "base64_vec")]
    pub attest: Vec<u8>,
    /// 64-byte ECDSA-P256 `r || s` signature over `SHA-256(attest)`.
    #[serde(with = "hex_vec")]
    pub signature: Vec<u8>,
    /// 65-byte uncompressed SEC1 point `0x04 || x || y`: the AK identity,
    /// TOFU-pinned at the verifier.
    #[serde(with = "hex_vec")]
    pub ak_sec1: Vec<u8>,
    /// Hex PCR digests in selection order (32 bytes each).
    pub pcr_values: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EnclaveAttestation {
    #[serde(with = "base64_vec")]
    pub document: Vec<u8>,
    #[serde(with = "hex_vec")]
    pub pcr0: Vec<u8>,
    #[serde(with = "hex_vec")]
    pub pcr1: Vec<u8>,
    #[serde(with = "hex_vec")]
    pub pcr2: Vec<u8>,
    #[serde(with = "hex_vec")]
    pub enclave_pubkey: Vec<u8>,
    pub timestamp: u64,
}

impl EnclaveAttestation {
    pub fn new(
        document: Vec<u8>,
        pcr0: Vec<u8>,
        pcr1: Vec<u8>,
        pcr2: Vec<u8>,
        enclave_pubkey: Vec<u8>,
        timestamp: u64,
    ) -> Self {
        Self {
            document,
            pcr0,
            pcr1,
            pcr2,
            enclave_pubkey,
            timestamp,
        }
    }

    pub fn pcrs_map(&self) -> std::collections::HashMap<u32, Vec<u8>> {
        let mut map = std::collections::HashMap::new();
        map.insert(0, self.pcr0.clone());
        map.insert(1, self.pcr1.clone());
        map.insert(2, self.pcr2.clone());
        map
    }
}

impl AnnouncePayload {
    pub fn new(
        group_pubkey: [u8; 32],
        share_index: u16,
        verifying_share: [u8; 33],
        proof_signature: [u8; 64],
        timestamp: u64,
    ) -> Self {
        Self {
            version: KFP_VERSION,
            group_pubkey,
            share_index,
            verifying_share,
            proof_signature,
            timestamp,
            capabilities: vec![
                "sign".into(),
                CAPABILITY_TAPROOT_TWEAK.into(),
                CAPABILITY_APPROVAL_PENDING.into(),
                CAPABILITY_WALLET_CHAIN.into(),
            ],
            name: None,
            attestation: None,
            tpm_attestation: None,
            member_proofs: Vec::new(),
        }
    }

    pub fn with_name(mut self, name: &str) -> Self {
        self.name = Some(name.to_string());
        self
    }

    pub fn with_capabilities(mut self, caps: Vec<String>) -> Self {
        self.capabilities = caps;
        self
    }

    pub fn with_attestation(mut self, attestation: EnclaveAttestation) -> Self {
        self.attestation = Some(attestation);
        self
    }

    pub fn with_tpm_attestation(mut self, evidence: TpmQuoteEvidence) -> Self {
        self.tpm_attestation = Some(evidence);
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AnnouncedXpub {
    pub xpub: String,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct XpubAnnouncePayload {
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub share_index: u16,
    pub recovery_xpubs: Vec<AnnouncedXpub>,
    pub created_at: u64,
}

impl XpubAnnouncePayload {
    pub fn new(
        group_pubkey: [u8; 32],
        share_index: u16,
        recovery_xpubs: Vec<AnnouncedXpub>,
    ) -> Self {
        Self {
            group_pubkey,
            share_index,
            recovery_xpubs,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

/// A holder's duress signal. Published when the holder is unlocked with its
/// DURESS credential instead of the real vault password: the holder withholds
/// its OPRF share (the box drops below threshold, fail-closed) and emits this.
///
/// It is signed (as a Nostr event) by the holder's dedicated duress-beacon key,
/// whose public key the cluster pins out of band, NOT by the vault-derived
/// identity (which duress mode never unlocks). Authenticity therefore comes from
/// the pinned signing key, so a network attacker cannot forge one. The random
/// `nonce` plus `created_at` bound replay: a captured beacon cannot be
/// re-published as a fresh signal. It carries no secret and (beyond the group id
/// every KFP event already tags) no sensitive data.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DuressBeaconPayload {
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub nonce: [u8; 32],
    pub created_at: u64,
}

impl DuressBeaconPayload {
    pub fn new(group_pubkey: [u8; 32], nonce: [u8; 32]) -> Self {
        Self {
            group_pubkey,
            nonce,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignRequestPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_vec")]
    pub message: Vec<u8>,
    pub message_type: String,
    pub participants: Vec<u16>,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Optional references to pre-exchanged round-1 nonces, one per participant.
    /// When present, each referenced participant consumes the matching pooled
    /// nonce instead of running the interactive commitment round. An empty (or
    /// absent) list falls back to the interactive round. Kept `#[serde(default)]`
    /// for wire compatibility with peers that predate nonce pre-exchange.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonce_refs: Vec<NonceRef>,
    /// Per-attempt salt folded into the session id derivation so a failover
    /// re-sample over the same participant set yields a distinct session.
    /// Responders echo it into their own derivation when validating the id.
    /// Kept `#[serde(default)]` for wire compatibility with peers that predate
    /// salted failover (an empty salt reproduces the original derivation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_salt: Vec<u8>,
    /// Domain-specific structured payload that lets the responder recompute
    /// the 32 bytes in `message` from a typed schema (#529 / #524). When
    /// present, the responder decodes it against `message_type` and refuses
    /// the request on any mismatch, closing the cross-domain spoof where a
    /// requester labels a Bitcoin sighash as `"nostr-event"` (or vice versa)
    /// to get it blind-signed. Kept `Option` + `serde(default)` so peers
    /// predating #529 stay wire-compatible; operators of hybrid groups
    /// enforce presence via [`crate::RequireStructuredPayloadHooks`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_bytes_opt"
    )]
    pub structured_payload: Option<Vec<u8>>,
    /// BIP-32 unhardened derivation path off the group pubkey (#487 PR 3).
    /// When non-empty, every FROST participant tweaks its KeyPackage by the
    /// composite BIP-32 scalar for this path before signing, and the
    /// aggregated signature verifies under the derived child pubkey rather
    /// than the group pubkey. Empty (or absent, for pre-#487 peers) means
    /// "sign under the group key" — the pre-existing behavior.
    ///
    /// Hardened indexes (>= 2^31) are refused at protocol validation: FROST
    /// groups have no group secret to hand out for hardened derivation, so
    /// only unhardened paths (`/0/*`, `/1/*`, etc.) are meaningful.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derivation_path: Vec<u32>,
    /// A key-path spend of a taproot output (BIP-341): every participant tweaks
    /// its share, after the `derivation_path` tweak, to the output key, so the
    /// aggregate verifies under the output key the spent scriptPubKey commits
    /// to. Only on a `bitcoin-sighash` request with its PSBT payload, whose
    /// spent scriptPubKey each signer checks against this tweak before
    /// committing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taproot_tweak: Option<TaprootTweakPayload>,
    /// The [`wallet_chain_id`] of the chaincode `derivation_path` derives under,
    /// never the chaincode itself. Absent means the legacy chaincode, which is
    /// what peers that predate it derive under. Each signer maps the id to a
    /// chaincode from its own state and refuses one it does not know, so a
    /// requester cannot choose the chaincode a co-signer derives with.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_bytes_option"
    )]
    pub wallet_chain: Option<[u8; 32]>,
}

/// The id a sign request names a wallet chain by: a tagged hash of its
/// chaincode, so the request does not reveal the chaincode.
pub fn wallet_chain_id(chaincode: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"keep-wallet-chain-id");
    hasher.update(chaincode);
    hasher.finalize().into()
}

/// The BIP-341 tweak of a key-path spend: no script tree (BIP-86) or the tree's
/// merkle root. Unknown fields are refused rather than ignored, so a later
/// extension is never silently signed for without.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaprootTweakPayload {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_bytes_option"
    )]
    pub merkle_root: Option<[u8; 32]>,
}

impl From<TaprootTweakPayload> for keep_core::frost::taproot::TaprootTweak {
    fn from(t: TaprootTweakPayload) -> Self {
        Self::new(t.merkle_root)
    }
}

/// BIP-32 says index >= 2^31 selects hardened derivation (needs the private
/// key). FROST groups only ever do unhardened public derivation.
pub(crate) const BIP32_HARDENED_INDEX_START: u32 = 0x8000_0000;

/// Cap on the derivation path depth carried in a sign request. BIP-86-style
/// wallets never exceed `/0/*` or `/1/*` (depth 2) below the account xpub,
/// and BIP-32 itself allows at most 255 levels. Bounding this at protocol
/// validate keeps a hostile peer from forcing a large derivation walk.
pub const MAX_DERIVATION_PATH_DEPTH: usize = 8;

mod hex_bytes_opt {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => s.serialize_str(&hex::encode(bytes)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            // Bound the encoded length before decoding so an oversized payload
            // is rejected without first allocating its Vec. Hex is two chars
            // per byte, so the decoded size cannot exceed the same cap
            // `validate` enforces.
            Some(h) if h.len() > super::MAX_STRUCTURED_PAYLOAD_SIZE.saturating_mul(2) => Err(
                serde::de::Error::custom("structured payload exceeds maximum size"),
            ),
            Some(h) => Ok(Some(hex::decode(&h).map_err(serde::de::Error::custom)?)),
            None => Ok(None),
        }
    }
}

/// A reference to a single pre-exchanged nonce/commitment pair.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NonceRef {
    /// Participant the reference applies to.
    pub share_index: u16,
    /// Identifier of the pooled nonce the participant must consume. A zero id
    /// is a sentinel meaning "commitment only" (e.g. the requester's own
    /// commitment), which participants read but never consume.
    #[serde(with = "hex_bytes")]
    pub nonce_id: [u8; 32],
    /// The participant's pre-exchanged commitment, echoed so the requester's
    /// signing package is self-contained.
    #[serde(with = "hex_vec")]
    pub commitment: Vec<u8>,
}

impl SignRequestPayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        message: Vec<u8>,
        message_type: &str,
        participants: Vec<u16>,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            message,
            message_type: message_type.to_string(),
            participants,
            created_at: Timestamp::now().as_secs(),
            metadata: None,
            nonce_refs: Vec::new(),
            session_salt: Vec::new(),
            structured_payload: None,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        }
    }

    /// Name the wallet chain `derivation_path` derives under by its
    /// [`wallet_chain_id`]. `None` is the legacy chain.
    pub fn with_wallet_chain(mut self, wallet_chain: Option<[u8; 32]>) -> Self {
        self.wallet_chain = wallet_chain;
        self
    }

    /// Ask for a key-path spend of a taproot output with this tweak.
    pub fn with_taproot_tweak(mut self, tweak: TaprootTweakPayload) -> Self {
        self.taproot_tweak = Some(tweak);
        self
    }

    /// Attach a BIP-32 unhardened derivation path off the group pubkey. On
    /// signing, every participant applies the composite BIP-32 tweak for
    /// this path and the aggregate signature verifies under the derived
    /// child pubkey. Empty path returns the request unchanged.
    pub fn with_derivation_path(mut self, path: Vec<u32>) -> Self {
        self.derivation_path = path;
        self
    }

    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn with_nonce_refs(mut self, nonce_refs: Vec<NonceRef>) -> Self {
        self.nonce_refs = nonce_refs;
        self
    }

    pub fn with_structured_payload(mut self, structured_payload: Vec<u8>) -> Self {
        self.structured_payload = Some(structured_payload);
        self
    }

    pub fn with_session_salt(mut self, salt: Vec<u8>) -> Self {
        self.session_salt = salt;
        self
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CommitmentPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    #[serde(with = "hex_vec")]
    pub commitment: Vec<u8>,
}

impl CommitmentPayload {
    pub fn new(session_id: [u8; 32], share_index: u16, commitment: Vec<u8>) -> Self {
        Self {
            session_id,
            share_index,
            commitment,
        }
    }
}

/// A single pre-exchanged commitment entry within a `NonceCommitment` broadcast.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PreExchangedCommitment {
    #[serde(with = "hex_bytes")]
    pub nonce_id: [u8; 32],
    #[serde(with = "hex_vec")]
    pub commitment: Vec<u8>,
}

/// Broadcast of pre-generated round-1 commitments offered for future signing
/// sessions. Secret nonces remain local; only commitments are shared.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NonceCommitmentPayload {
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub share_index: u16,
    pub commitments: Vec<PreExchangedCommitment>,
    pub created_at: u64,
}

impl NonceCommitmentPayload {
    pub fn new(
        group_pubkey: [u8; 32],
        share_index: u16,
        commitments: Vec<PreExchangedCommitment>,
    ) -> Self {
        Self {
            group_pubkey,
            share_index,
            commitments,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

/// Sent by a co-signer whose approval of a sign request is waiting on a human,
/// so a requester announcing [`CAPABILITY_APPROVAL_PENDING`] keeps the round
/// open up to its approval cap instead of abandoning it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignApprovalPendingPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    pub created_at: u64,
}

impl SignApprovalPendingPayload {
    pub fn new(session_id: [u8; 32], share_index: u16) -> Self {
        Self {
            session_id,
            share_index,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignatureSharePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    #[serde(with = "hex_vec")]
    pub signature_share: Vec<u8>,
}

impl SignatureSharePayload {
    pub fn new(session_id: [u8; 32], share_index: u16, signature_share: Vec<u8>) -> Self {
        Self {
            session_id,
            share_index,
            signature_share,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignatureCompletePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes_64")]
    pub signature: [u8; 64],
    #[serde(with = "hex_bytes")]
    pub message_hash: [u8; 32],
}

impl SignatureCompletePayload {
    pub fn new(session_id: [u8; 32], signature: [u8; 64], message_hash: [u8; 32]) -> Self {
        Self {
            session_id,
            signature,
            message_hash,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PingPayload {
    #[serde(with = "hex_bytes")]
    pub challenge: [u8; 32],
    pub timestamp: u64,
}

impl PingPayload {
    pub fn new() -> Self {
        Self {
            // rng-hygiene: ok - the challenge is never checked. `handle_pong`
            // binds the payload and drops it; responsiveness is decided by
            // comparing pong arrival instants, so a degraded challenge changes
            // nothing here. Adding a fallible `try_new` for the one production
            // caller is the fix, tracked separately, along with the question of
            // whether an unverified challenge should exist at all.
            challenge: keep_core::crypto::random_bytes::<32>(),
            timestamp: Timestamp::now().as_secs(),
        }
    }
}

impl Default for PingPayload {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PongPayload {
    #[serde(with = "hex_bytes")]
    pub challenge: [u8; 32],
    pub timestamp: u64,
}

impl PongPayload {
    pub fn from_ping(ping: &PingPayload) -> Self {
        Self {
            challenge: ping.challenge,
            timestamp: Timestamp::now().as_secs(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ErrorPayload {
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "hex_bytes_option")]
    pub session_id: Option<[u8; 32]>,
    pub code: String,
    pub message: String,
}

impl ErrorPayload {
    pub fn new(code: &str, message: &str) -> Self {
        Self {
            session_id: None,
            code: code.to_string(),
            message: message.to_string(),
        }
    }

    pub fn with_session(mut self, session_id: [u8; 32]) -> Self {
        self.session_id = Some(session_id);
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EcdhRequestPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_bytes_33")]
    pub recipient_pubkey: [u8; 33],
    pub participants: Vec<u16>,
    pub created_at: u64,
}

impl EcdhRequestPayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        recipient_pubkey: [u8; 33],
        participants: Vec<u16>,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            recipient_pubkey,
            participants,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EcdhSharePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    #[serde(with = "hex_vec")]
    pub partial_point: Vec<u8>,
}

impl EcdhSharePayload {
    pub fn new(session_id: [u8; 32], share_index: u16, partial_point: Vec<u8>) -> Self {
        Self {
            session_id,
            share_index,
            partial_point,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct EcdhCompletePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_vec_zeroizing")]
    pub shared_secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for EcdhCompletePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdhCompletePayload")
            .field("session_id", &hex::encode(self.session_id))
            .field("shared_secret", &"[REDACTED]")
            .finish()
    }
}

impl EcdhCompletePayload {
    pub fn new(session_id: [u8; 32], shared_secret: [u8; 32]) -> Self {
        Self {
            session_id,
            shared_secret: Zeroizing::new(shared_secret.to_vec()),
        }
    }
}

/// Box → holder: a request to evaluate the box's blinded element with the
/// holder's dedicated OPRF key share. Mirrors [`EcdhRequestPayload`] but carries
/// a 33-byte blinded element instead of a recipient pubkey, plus the requester's
/// share index so the holder can bind the requester pubkey to a known peer.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OprfEvalRequestPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_bytes_33")]
    pub blinded: [u8; 33],
    pub participants: Vec<u16>,
    pub requester_share_index: u16,
    pub created_at: u64,
}

impl OprfEvalRequestPayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        blinded: [u8; 33],
        participants: Vec<u16>,
        requester_share_index: u16,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            blinded,
            participants,
            requester_share_index,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

/// Holder → box: a partial OPRF evaluation. `partial` is the 65-byte wire
/// encoding from `keep_core::oprf::unlock::evaluate`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OprfEvalSharePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    #[serde(with = "hex_vec")]
    pub partial: Vec<u8>,
}

impl OprfEvalSharePayload {
    pub fn new(session_id: [u8; 32], share_index: u16, partial: Vec<u8>) -> Self {
        Self {
            session_id,
            share_index,
            partial,
        }
    }
}

/// Dealer (box) → holder: a trusted-dealer OPRF enrollment carrying the holder's
/// dedicated OPRF secret key share. `share` is the 64-byte
/// `keep_core::oprf::threshold::serialize_key_share` output and is the most
/// sensitive payload in the protocol; it is delivered NIP-44 encrypted to the
/// target peer's pubkey and REDACTED from `Debug` (mirrors [`EcdhCompletePayload`]).
#[derive(Serialize, Deserialize, Clone)]
pub struct OprfEnrollPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub dealer_index: u16,
    pub target_index: u16,
    pub threshold: u16,
    pub total: u16,
    #[serde(with = "hex_vec_zeroizing")]
    pub share: Zeroizing<Vec<u8>>,
    pub created_at: u64,
}

impl OprfEnrollPayload {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        dealer_index: u16,
        target_index: u16,
        threshold: u16,
        total: u16,
        share: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            dealer_index,
            target_index,
            threshold,
            total,
            share,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

impl std::fmt::Debug for OprfEnrollPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OprfEnrollPayload")
            .field("session_id", &hex::encode(self.session_id))
            .field("group_pubkey", &hex::encode(self.group_pubkey))
            .field("dealer_index", &self.dealer_index)
            .field("target_index", &self.target_index)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("share", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Holder → dealer: acknowledgement that the enrollment share was received and
/// validated. Carries the holder's own FROST share index so the dealer can bind
/// the acking pubkey to a known peer.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OprfEnrollAckPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
}

impl OprfEnrollAckPayload {
    pub fn new(session_id: [u8; 32], share_index: u16) -> Self {
        Self {
            session_id,
            share_index,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RefreshRequestPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub participants: Vec<u16>,
    pub created_at: u64,
}

impl RefreshRequestPayload {
    pub fn new(session_id: [u8; 32], group_pubkey: [u8; 32], participants: Vec<u16>) -> Self {
        Self {
            session_id,
            group_pubkey,
            participants,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RefreshRound1Payload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    #[serde(with = "hex_vec")]
    pub package: Vec<u8>,
    pub created_at: u64,
}

impl RefreshRound1Payload {
    pub fn new(session_id: [u8; 32], share_index: u16, package: Vec<u8>) -> Self {
        Self {
            session_id,
            share_index,
            package,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

impl std::fmt::Debug for RefreshRound1Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshRound1Payload")
            .field("session_id", &hex::encode(self.session_id))
            .field("share_index", &self.share_index)
            .field("package", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RefreshRound2Payload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    pub target_index: u16,
    #[serde(with = "hex_vec")]
    pub package: Vec<u8>,
    pub created_at: u64,
}

impl RefreshRound2Payload {
    pub fn new(
        session_id: [u8; 32],
        share_index: u16,
        target_index: u16,
        package: Vec<u8>,
    ) -> Self {
        Self {
            session_id,
            share_index,
            target_index,
            package,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

impl std::fmt::Debug for RefreshRound2Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshRound2Payload")
            .field("session_id", &hex::encode(self.session_id))
            .field("share_index", &self.share_index)
            .field("target_index", &self.target_index)
            .field("package", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RefreshCompletePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    pub share_index: u16,
    pub success: bool,
    pub created_at: u64,
}

impl RefreshCompletePayload {
    pub fn new(session_id: [u8; 32], share_index: u16, success: bool) -> Self {
        Self {
            session_id,
            share_index,
            success,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WalletPolicy {
    pub recovery_tiers: Vec<PolicyTier>,
    /// Monotonic version of the descriptor this policy is associated with.
    /// Defaults to `1` so existing on-wire payloads and stored sessions
    /// continue to deserialize unchanged. The value is folded into the policy
    /// hash only when `> 1`, preserving v1 canonical hashes. A value of `0`
    /// is rejected at deserialize time so the canonical hash domain (which
    /// only differs for v>=2) can never alias.
    #[serde(
        default = "default_policy_version",
        deserialize_with = "deserialize_nonzero_policy_version"
    )]
    pub version: u32,
}

fn deserialize_nonzero_policy_version<'de, D>(deserializer: D) -> std::result::Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    let v = u32::deserialize(deserializer)?;
    if v == 0 {
        return Err(serde::de::Error::custom(
            "WalletPolicy.version must be >= 1",
        ));
    }
    Ok(v)
}

/// Default value for [`WalletPolicy::version`] used when deserializing legacy
/// payloads that predate descriptor versioning.
pub fn default_policy_version() -> u32 {
    1
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PolicyTier {
    pub threshold: u32,
    pub key_slots: Vec<KeySlot>,
    pub timelock_months: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeySlot {
    Participant { share_index: u16 },
    External { xpub: String, fingerprint: String },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DescriptorProposePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub created_at: u64,
    pub network: String,
    pub policy: WalletPolicy,
    pub initiator_xpub: String,
    pub initiator_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl DescriptorProposePayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        created_at: u64,
        network: &str,
        policy: WalletPolicy,
        initiator_xpub: &str,
        initiator_fingerprint: &str,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            created_at,
            network: network.to_string(),
            policy,
            initiator_xpub: initiator_xpub.to_string(),
            initiator_fingerprint: initiator_fingerprint.to_string(),
            timeout_secs: None,
        }
    }

    pub fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = Some(timeout_secs);
        self
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DescriptorContributePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub share_index: u16,
    pub account_xpub: String,
    pub fingerprint: String,
    pub created_at: u64,
}

impl DescriptorContributePayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        share_index: u16,
        account_xpub: &str,
        fingerprint: &str,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            share_index,
            account_xpub: account_xpub.to_string(),
            fingerprint: fingerprint.to_string(),
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DescriptorFinalizePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub external_descriptor: String,
    pub internal_descriptor: String,
    #[serde(with = "hex_bytes")]
    pub policy_hash: [u8; 32],
    #[serde(with = "string_key_btreemap")]
    pub contributions: std::collections::BTreeMap<u16, crate::descriptor_session::XpubContribution>,
    pub created_at: u64,
}

impl DescriptorFinalizePayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        external_descriptor: &str,
        internal_descriptor: &str,
        policy_hash: [u8; 32],
        contributions: std::collections::BTreeMap<u16, crate::descriptor_session::XpubContribution>,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            external_descriptor: external_descriptor.to_string(),
            internal_descriptor: internal_descriptor.to_string(),
            policy_hash,
            contributions,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DescriptorAckPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub descriptor_hash: [u8; 32],
    #[serde(with = "base64_vec")]
    pub key_proof_psbt: Vec<u8>,
    pub created_at: u64,
}

impl DescriptorAckPayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        descriptor_hash: [u8; 32],
        key_proof_psbt: Vec<u8>,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            descriptor_hash,
            key_proof_psbt,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DescriptorNackPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub reason: String,
    pub created_at: u64,
}

impl DescriptorNackPayload {
    pub fn new(session_id: [u8; 32], group_pubkey: [u8; 32], reason: &str) -> Self {
        Self {
            session_id,
            group_pubkey,
            reason: reason.to_string(),
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

/// Single-shot link announcement that the descriptor identified by
/// `new_descriptor_hash` (at version `new_version`) supersedes
/// `old_descriptor_hash`. Sent by the migration initiator after the
/// `DescriptorComplete` event has fired for both ends. Peers persist the
/// linkage on their own WalletDescriptor record (via
/// `previous_descriptor_hash`); there is no new FROST sub-protocol.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DescriptorMigratePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub old_descriptor_hash: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub new_descriptor_hash: [u8; 32],
    pub new_version: u32,
    pub created_at: u64,
}

/// Minimum policy/descriptor version that may participate in a
/// `DescriptorMigrate` link (the predecessor is the implicit v1, so the
/// migrated descriptor must be at least v2).
pub const MIN_DESCRIPTOR_MIGRATION_VERSION: u32 = 2;

impl DescriptorMigratePayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        old_descriptor_hash: [u8; 32],
        new_descriptor_hash: [u8; 32],
        new_version: u32,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            old_descriptor_hash,
            new_descriptor_hash,
            new_version,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }

    /// Wire-format invariants checked at both encode and decode time.
    /// Centralized so initiator-side helpers and inbound `KfpMessage::validate`
    /// do not drift apart.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.new_version < MIN_DESCRIPTOR_MIGRATION_VERSION {
            return Err("Descriptor migrate new_version must be >= 2");
        }
        if self.old_descriptor_hash == self.new_descriptor_hash {
            return Err("Descriptor migrate hashes must differ");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PsbtInputInfo {
    pub index: u32,
    pub value_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PsbtOutputInfo {
    pub index: u32,
    pub value_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default)]
    pub is_change: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PsbtProposePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub descriptor_hash: [u8; 32],
    pub tier_index: u32,
    #[serde(with = "base64_vec")]
    pub psbt: Vec<u8>,
    pub fee_sats: u64,
    #[serde(default)]
    pub inputs: Vec<PsbtInputInfo>,
    #[serde(default)]
    pub outputs: Vec<PsbtOutputInfo>,
    #[serde(default)]
    pub expected_signers: Vec<u16>,
    #[serde(default)]
    pub expected_fingerprints: Vec<String>,
    pub required_threshold: u32,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl PsbtProposePayload {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        descriptor_hash: [u8; 32],
        tier_index: u32,
        psbt: Vec<u8>,
        fee_sats: u64,
        required_threshold: u32,
        created_at: u64,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            descriptor_hash,
            tier_index,
            psbt,
            fee_sats,
            inputs: Vec::new(),
            outputs: Vec::new(),
            expected_signers: Vec::new(),
            expected_fingerprints: Vec::new(),
            required_threshold,
            created_at,
            timeout_secs: None,
        }
    }

    pub fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = Some(timeout_secs);
        self
    }

    pub fn with_inputs(mut self, inputs: Vec<PsbtInputInfo>) -> Self {
        self.inputs = inputs;
        self
    }

    pub fn with_outputs(mut self, outputs: Vec<PsbtOutputInfo>) -> Self {
        self.outputs = outputs;
        self
    }

    pub fn with_expected_signers(mut self, signers: Vec<u16>) -> Self {
        self.expected_signers = signers;
        self
    }

    pub fn with_expected_fingerprints(mut self, fps: Vec<String>) -> Self {
        self.expected_fingerprints = fps;
        self
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PsbtSignPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_share_index: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_fingerprint: Option<String>,
    #[serde(with = "base64_vec")]
    pub psbt: Vec<u8>,
    pub created_at: u64,
}

impl PsbtSignPayload {
    pub fn new(
        session_id: [u8; 32],
        group_pubkey: [u8; 32],
        signer_share_index: Option<u16>,
        signer_fingerprint: Option<String>,
        psbt: Vec<u8>,
    ) -> Self {
        Self {
            session_id,
            group_pubkey,
            signer_share_index,
            signer_fingerprint,
            psbt,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PsbtFinalizePayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    #[serde(with = "base64_vec")]
    pub psbt: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "base64_vec_option")]
    pub final_tx: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "hex_bytes_option")]
    pub txid: Option<[u8; 32]>,
    pub created_at: u64,
}

impl PsbtFinalizePayload {
    pub fn new(session_id: [u8; 32], group_pubkey: [u8; 32], psbt: Vec<u8>) -> Self {
        Self {
            session_id,
            group_pubkey,
            psbt,
            final_tx: None,
            txid: None,
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn with_final_tx(mut self, tx: Vec<u8>, txid: [u8; 32]) -> Self {
        self.final_tx = Some(tx);
        self.txid = Some(txid);
        self
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PsbtAbortPayload {
    #[serde(with = "hex_bytes")]
    pub session_id: [u8; 32],
    #[serde(with = "hex_bytes")]
    pub group_pubkey: [u8; 32],
    pub reason: String,
    pub created_at: u64,
}

impl PsbtAbortPayload {
    pub fn new(session_id: [u8; 32], group_pubkey: [u8; 32], reason: &str) -> Self {
        Self {
            session_id,
            group_pubkey,
            reason: reason.to_string(),
            created_at: Timestamp::now().as_secs(),
        }
    }

    pub fn is_within_replay_window(&self, window_secs: u64) -> bool {
        within_replay_window(self.created_at, window_secs)
    }
}

macro_rules! hex_bytes_serde {
    ($mod_name:ident, $size:expr) => {
        mod $mod_name {
            use serde::{Deserialize, Deserializer, Serializer};

            pub fn serialize<S>(bytes: &[u8; $size], serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&hex::encode(bytes))
            }

            pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; $size], D::Error>
            where
                D: Deserializer<'de>,
            {
                let s = String::deserialize(deserializer)?;
                let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
                bytes
                    .try_into()
                    .map_err(|_| serde::de::Error::custom(format!("expected {} bytes", $size)))
            }
        }
    };
}

hex_bytes_serde!(hex_bytes, 32);
hex_bytes_serde!(hex_bytes_33, 33);
hex_bytes_serde!(hex_bytes_64, 64);

mod hex_bytes_option {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(opt: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match opt {
            Some(bytes) => serializer.serialize_some(&hex::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => {
                let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 32 bytes"))?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }
}

mod hex_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

mod hex_vec_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(bytes: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes.as_slice()))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s)
            .map(Zeroizing::new)
            .map_err(serde::de::Error::custom)
    }
}

mod string_key_btreemap {
    use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
    use serde::ser::{Serialize, SerializeMap, Serializer};
    use std::collections::BTreeMap;
    use std::fmt;
    use std::str::FromStr;

    pub fn serialize<S, V>(map: &BTreeMap<u16, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        V: Serialize,
    {
        let mut m = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            m.serialize_entry(&k.to_string(), v)?;
        }
        m.end()
    }

    pub fn deserialize<'de, D, V>(deserializer: D) -> Result<BTreeMap<u16, V>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        struct StringKeyVisitor<V>(std::marker::PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for StringKeyVisitor<V> {
            type Value = BTreeMap<u16, V>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map with string-encoded u16 keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut result = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, V>()? {
                    let k = u16::from_str(&key).map_err(serde::de::Error::custom)?;
                    result.insert(k, value);
                }
                Ok(result)
            }
        }

        deserializer.deserialize_map(StringKeyVisitor(std::marker::PhantomData))
    }
}

mod base64_vec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use base64::Engine;
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        use base64::Engine;
        let s = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(&s)
            .map_err(serde::de::Error::custom)
    }
}

mod base64_vec_option {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(opt: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use base64::Engine;
        match opt {
            Some(bytes) => {
                serializer.serialize_some(&base64::engine::general_purpose::STANDARD.encode(bytes))
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        use base64::Engine;
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => base64::engine::general_purpose::STANDARD
                .decode(&s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_announce_serialization() {
        let payload =
            AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890).with_name("test");
        let msg = KfpMessage::Announce(payload);

        let json = msg.to_json().unwrap();
        let parsed: KfpMessage = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::Announce(p) => {
                assert_eq!(p.share_index, 1);
                assert_eq!(p.name, Some("test".into()));
                assert_eq!(p.verifying_share, [2u8; 33]);
                assert_eq!(p.proof_signature, [3u8; 64]);
                assert_eq!(p.timestamp, 1234567890);
            }
            _ => panic!("expected Announce"),
        }
    }

    #[test]
    fn test_announce_tpm_validate_rejects_bad_evidence() {
        let good_ak = {
            let mut v = vec![0x04u8];
            v.extend_from_slice(&[1u8; 64]);
            v
        };
        let mk = |sig: Vec<u8>, ak: Vec<u8>| {
            let ev = TpmQuoteEvidence {
                attest: vec![0xff; 8],
                signature: sig,
                ak_sec1: ak,
                pcr_values: vec!["00".repeat(32)],
            };
            KfpMessage::Announce(
                AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890)
                    .with_tpm_attestation(ev),
            )
        };

        // A 63-byte signature is rejected.
        assert!(mk(vec![0u8; 63], good_ak.clone()).validate().is_err());
        // A 64-byte ak_sec1 is rejected.
        assert!(mk(vec![0u8; 64], vec![0x04u8; 64]).validate().is_err());
        // The well-formed evidence passes the bound checks.
        assert!(mk(vec![0u8; 64], good_ak).validate().is_ok());
    }

    #[test]
    fn sign_request_participants_must_be_distinct_and_nonzero() {
        let request = |participants: Vec<u16>| {
            KfpMessage::SignRequest(SignRequestPayload::new(
                [2u8; 32],
                [3u8; 32],
                vec![4],
                "raw",
                participants,
            ))
        };
        for participants in [vec![1u16, 1], vec![0, 2], vec![2, 1, 2]] {
            assert!(
                request(participants.clone()).validate().is_err(),
                "{participants:?}"
            );
        }
        assert!(request(vec![2, 1]).validate().is_ok());
    }

    #[test]
    fn test_sign_request_serialization() {
        let payload =
            SignRequestPayload::new([2u8; 32], [3u8; 32], vec![4, 5, 6], "raw", vec![1, 2]);

        let msg = KfpMessage::SignRequest(payload);
        let json = msg.to_json().unwrap();
        let parsed: KfpMessage = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::SignRequest(p) => {
                assert_eq!(p.message, vec![4, 5, 6]);
                assert_eq!(p.participants, vec![1, 2]);
            }
            _ => panic!("expected SignRequest"),
        }
    }

    #[test]
    fn test_message_type() {
        let msg = KfpMessage::Ping(PingPayload::new());
        assert_eq!(msg.message_type(), "ping");
    }

    /// #529 wire compat: a request without a structured_payload MUST omit the
    /// field on the wire so peers running pre-#529 code parse it unchanged.
    #[test]
    fn sign_request_without_structured_payload_omits_field_on_wire() {
        let payload = SignRequestPayload::new(
            [2u8; 32],
            [3u8; 32],
            vec![4, 5, 6],
            MSG_TYPE_NOSTR_EVENT,
            vec![1, 2],
        );
        let msg = KfpMessage::SignRequest(payload);
        let json = msg.to_json().unwrap();
        assert!(
            !json.contains("structured_payload"),
            "absent structured_payload must serialize as omitted, not null: {json}"
        );
    }

    /// #529 wire compat: a request WITH a structured_payload round-trips as
    /// hex on the wire, matching the `message` / `nonce_id` conventions.
    #[test]
    fn sign_request_with_structured_payload_round_trips_hex() {
        let structured = vec![0xDEu8, 0xAD, 0xBE, 0xEF];
        let payload = SignRequestPayload::new(
            [2u8; 32],
            [3u8; 32],
            vec![4, 5, 6],
            MSG_TYPE_NOSTR_EVENT,
            vec![1, 2],
        )
        .with_structured_payload(structured.clone());

        let msg = KfpMessage::SignRequest(payload);
        let json = msg.to_json().unwrap();
        assert!(json.contains("\"deadbeef\""));
        let parsed: KfpMessage = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::SignRequest(p) => {
                assert_eq!(p.structured_payload.as_deref(), Some(structured.as_slice()));
            }
            _ => panic!("expected SignRequest"),
        }
    }

    /// #529: a payload above `MAX_STRUCTURED_PAYLOAD_SIZE` is refused at
    /// validation so responders never allocate arbitrary memory for it.
    #[test]
    fn oversized_structured_payload_refused_at_validate() {
        let oversized = vec![0u8; MAX_STRUCTURED_PAYLOAD_SIZE + 1];
        let payload = SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![1, 2, 3],
            MSG_TYPE_NOSTR_EVENT,
            vec![1, 2],
        )
        .with_structured_payload(oversized);
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_err());
    }

    /// #529: an oversized *encoded* structured payload is rejected during
    /// deserialization, before `hex::decode` allocates the Vec, so a peer
    /// cannot force arbitrary allocation ahead of the `validate` size gate.
    #[test]
    fn oversized_encoded_structured_payload_refused_before_decode() {
        let payload = SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![1, 2, 3],
            MSG_TYPE_NOSTR_EVENT,
            vec![1, 2],
        );
        let msg = KfpMessage::SignRequest(payload);
        let mut value: serde_json::Value = serde_json::from_str(&msg.to_json().unwrap()).unwrap();
        // Hex string one decoded byte over the cap (two chars per byte).
        let oversized_hex = "00".repeat(MAX_STRUCTURED_PAYLOAD_SIZE + 1);
        value["structured_payload"] = serde_json::Value::String(oversized_hex);
        let json = serde_json::to_string(&value).unwrap();
        // Assert on the deserialize-time message so this pins the before-decode
        // guard specifically, not the later `validate` size gate (which would
        // also reject and carries a distinct, capitalized message).
        let err = KfpMessage::from_json(&json).expect_err("oversized payload must be refused");
        assert!(err
            .to_string()
            .contains("structured payload exceeds maximum size"));
    }

    fn tweaked_request(message_type: &str, payload: bool) -> SignRequestPayload {
        let mut p =
            SignRequestPayload::new([1u8; 32], [2u8; 32], vec![3; 32], message_type, vec![1, 2])
                .with_taproot_tweak(TaprootTweakPayload::default());
        if payload {
            p = p.with_structured_payload(b"{}".to_vec());
        }
        p
    }

    /// A taproot tweak is only meaningful on a Bitcoin sighash whose PSBT payload
    /// co-signers check the spent output against.
    #[test]
    fn a_taproot_tweak_needs_a_bitcoin_sighash_with_its_payload() {
        for (message_type, payload, ok) in [
            (MSG_TYPE_BITCOIN_SIGHASH, true, true),
            (MSG_TYPE_BITCOIN_SIGHASH, false, false),
            (MSG_TYPE_RAW, true, false),
            (MSG_TYPE_NOSTR_EVENT, true, false),
        ] {
            let msg = KfpMessage::SignRequest(tweaked_request(message_type, payload));
            assert_eq!(
                msg.validate().is_ok(),
                ok,
                "{message_type} payload={payload}"
            );
        }
    }

    /// A request names its wallet chain by a hex id that never is the chaincode,
    /// and a legacy request leaves it out, so it is the bytes peers that
    /// predate chains send and read. A chain without a path is refused.
    #[test]
    fn the_wallet_chain_wire_format() {
        let chaincode = [0x42u8; 32];
        let id = wallet_chain_id(&chaincode);
        assert_ne!(id, chaincode);
        let legacy =
            tweaked_request(MSG_TYPE_BITCOIN_SIGHASH, true).with_derivation_path(vec![0, 1]);
        let json = serde_json::to_value(&legacy).unwrap();
        assert!(json.get("wallet_chain").is_none(), "{json}");
        let back: SignRequestPayload = serde_json::from_value(json).unwrap();
        assert_eq!(back.wallet_chain, None);

        let on_chain = legacy.clone().with_wallet_chain(Some(id));
        let json = serde_json::to_value(&on_chain).unwrap();
        assert_eq!(json["wallet_chain"], serde_json::json!(hex::encode(id)));
        assert!(!json.to_string().contains(&hex::encode(chaincode)));
        let back: SignRequestPayload = serde_json::from_value(json).unwrap();
        assert_eq!(back.wallet_chain, Some(id));
        assert!(KfpMessage::SignRequest(on_chain).validate().is_ok());

        let pathless = tweaked_request(MSG_TYPE_BITCOIN_SIGHASH, true).with_wallet_chain(Some(id));
        assert!(KfpMessage::SignRequest(pathless).validate().is_err());
    }

    #[test]
    fn the_taproot_tweak_wire_format() {
        let root = [0xabu8; 32];
        let with_root = tweaked_request(MSG_TYPE_BITCOIN_SIGHASH, true).with_taproot_tweak(
            TaprootTweakPayload {
                merkle_root: Some(root),
            },
        );
        let json = serde_json::to_value(&with_root).unwrap();
        assert_eq!(
            json["taproot_tweak"],
            serde_json::json!({"merkle_root": hex::encode(root)})
        );
        let back: SignRequestPayload = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.taproot_tweak,
            Some(TaprootTweakPayload {
                merkle_root: Some(root)
            })
        );

        let bip86 = serde_json::to_value(tweaked_request(MSG_TYPE_BITCOIN_SIGHASH, true)).unwrap();
        assert_eq!(bip86["taproot_tweak"], serde_json::json!({}));

        let mut untweaked = serde_json::to_value(SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![3; 32],
            MSG_TYPE_RAW,
            vec![1, 2],
        ))
        .unwrap();
        assert!(
            untweaked.get("taproot_tweak").is_none(),
            "absent, as older peers send it"
        );
        let back: SignRequestPayload = serde_json::from_value(untweaked.clone()).unwrap();
        assert_eq!(back.taproot_tweak, None);

        untweaked["taproot_tweak"] = serde_json::json!({"leaf": "00"});
        assert!(
            serde_json::from_value::<SignRequestPayload>(untweaked).is_err(),
            "a tweak this version does not understand must not be signed for without"
        );
    }

    #[test]
    fn announces_say_they_apply_the_taproot_tweak() {
        let announce = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 0);
        assert!(announce
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_TAPROOT_TWEAK));
        assert!(announce
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_APPROVAL_PENDING));
        assert!(announce
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_WALLET_CHAIN));
        assert!(announce.capabilities.iter().any(|c| c == "sign"));
    }

    /// The pending report round-trips, and a node that predates it fails to
    /// parse it, which its receive path drops without a reply.
    #[test]
    fn approval_pending_round_trips_and_is_unknown_to_older_nodes() {
        let msg = KfpMessage::SignApprovalPending(SignApprovalPendingPayload::new([7u8; 32], 2));
        let json = msg.to_json().unwrap();
        assert!(matches!(
            KfpMessage::from_json(&json).unwrap(),
            KfpMessage::SignApprovalPending(p) if p.session_id == [7u8; 32] && p.share_index == 2
        ));
        let older = json.replace("sign_approval_pending", "a_message_from_the_future");
        assert!(KfpMessage::from_json(&older).is_err());

        let zero = KfpMessage::SignApprovalPending(SignApprovalPendingPayload::new([7u8; 32], 0));
        assert!(zero.validate().is_err());
    }

    /// A derivation path deeper than `MAX_DERIVATION_PATH_DEPTH` is refused at
    /// validation so a hostile peer cannot force a large derivation walk.
    #[test]
    fn oversized_derivation_path_refused_at_validate() {
        let path: Vec<u32> = (0..=MAX_DERIVATION_PATH_DEPTH as u32).collect();
        let payload = SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![1, 2, 3],
            MSG_TYPE_NOSTR_EVENT,
            vec![1, 2],
        )
        .with_derivation_path(path);
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_err());
    }

    /// A hardened index (>= 2^31) is refused: FROST groups have no group
    /// secret for hardened derivation, only unhardened paths are meaningful.
    #[test]
    fn hardened_derivation_index_refused_at_validate() {
        let payload = SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![1, 2, 3],
            MSG_TYPE_NOSTR_EVENT,
            vec![1, 2],
        )
        .with_derivation_path(vec![0, BIP32_HARDENED_INDEX_START]);
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_message_size_limit() {
        let oversized_message = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let payload =
            SignRequestPayload::new([1u8; 32], [2u8; 32], oversized_message, "raw", vec![1, 2]);
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_participants_limit() {
        let too_many_participants: Vec<u16> = (0..=MAX_PARTICIPANTS as u16).collect();
        let payload = SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![1, 2, 3],
            "raw",
            too_many_participants,
        );
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_commitment_size_limit() {
        let oversized_commitment = vec![0u8; MAX_COMMITMENT_SIZE + 1];
        let payload = CommitmentPayload::new([1u8; 32], 1, oversized_commitment);
        let msg = KfpMessage::Commitment(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_signature_share_size_limit() {
        let oversized_share = vec![0u8; MAX_SIGNATURE_SHARE_SIZE + 1];
        let payload = SignatureSharePayload::new([1u8; 32], 1, oversized_share);
        let msg = KfpMessage::SignatureShare(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_valid_message_passes_validation() {
        let payload =
            SignRequestPayload::new([1u8; 32], [2u8; 32], vec![1, 2, 3], "raw", vec![1, 2]);
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn test_announce_name_limit() {
        let oversized_name = "a".repeat(MAX_NAME_LENGTH + 1);
        let payload = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890)
            .with_name(&oversized_name);
        let msg = KfpMessage::Announce(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_announce_capabilities_count_limit() {
        let too_many_caps: Vec<String> =
            (0..=MAX_CAPABILITIES).map(|i| format!("cap{i}")).collect();
        let mut payload = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890);
        payload.capabilities = too_many_caps;
        let msg = KfpMessage::Announce(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_announce_capability_length_limit() {
        let oversized_cap = "a".repeat(MAX_CAPABILITY_LENGTH + 1);
        let mut payload = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890);
        payload.capabilities = vec![oversized_cap];
        let msg = KfpMessage::Announce(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_error_code_limit() {
        let oversized_code = "a".repeat(MAX_ERROR_CODE_LENGTH + 1);
        let payload = ErrorPayload::new(&oversized_code, "test");
        let msg = KfpMessage::Error(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_error_message_limit() {
        let oversized_message = "a".repeat(MAX_ERROR_MESSAGE_LENGTH + 1);
        let payload = ErrorPayload::new("test", &oversized_message);
        let msg = KfpMessage::Error(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_valid_announce_passes_validation() {
        let payload = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890)
            .with_name("Test Node")
            .with_capabilities(vec!["sign".into()]);
        let msg = KfpMessage::Announce(payload);
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn test_valid_error_passes_validation() {
        let payload = ErrorPayload::new("invalid_session", "Session not found");
        let msg = KfpMessage::Error(payload);
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn test_message_type_limit() {
        let oversized_type = "a".repeat(MAX_MESSAGE_TYPE_LENGTH + 1);
        let payload = SignRequestPayload::new(
            [1u8; 32],
            [2u8; 32],
            vec![1, 2, 3],
            &oversized_type,
            vec![1, 2],
        );
        let msg = KfpMessage::SignRequest(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_replay_window_validation() {
        let payload =
            SignRequestPayload::new([1u8; 32], [2u8; 32], vec![3, 4, 5], "raw", vec![1, 2]);

        assert!(payload.is_within_replay_window(DEFAULT_REPLAY_WINDOW_SECS));
        assert!(payload.is_within_replay_window(60));
        assert!(payload.is_within_replay_window(1));

        let mut old_payload = payload.clone();
        old_payload.created_at = Timestamp::now().as_secs() - 400;
        assert!(!old_payload.is_within_replay_window(DEFAULT_REPLAY_WINDOW_SECS));
        assert!(old_payload.is_within_replay_window(500));

        let mut slight_future = payload.clone();
        slight_future.created_at = Timestamp::now().as_secs() + 10;
        assert!(slight_future.is_within_replay_window(DEFAULT_REPLAY_WINDOW_SECS));

        let mut far_future = payload.clone();
        far_future.created_at = Timestamp::now().as_secs() + 400;
        assert!(!far_future.is_within_replay_window(DEFAULT_REPLAY_WINDOW_SECS));
        assert!(!far_future.is_within_replay_window(500));
    }

    #[test]
    fn test_announce_with_attestation_serialization() {
        let attestation = EnclaveAttestation::new(
            vec![0xDE, 0xAD, 0xBE, 0xEF],
            vec![0u8; 48],
            vec![1u8; 48],
            vec![2u8; 48],
            vec![3u8; 32],
            1234567890,
        );
        let payload = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890)
            .with_name("test-enclave")
            .with_attestation(attestation);
        let msg = KfpMessage::Announce(payload);

        let json = msg.to_json().unwrap();
        let parsed: KfpMessage = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::Announce(p) => {
                assert_eq!(p.share_index, 1);
                assert_eq!(p.name, Some("test-enclave".into()));
                let att = p.attestation.expect("attestation should be present");
                assert_eq!(att.document, vec![0xDE, 0xAD, 0xBE, 0xEF]);
                assert_eq!(att.pcr0.len(), 48);
                assert_eq!(att.pcr1.len(), 48);
                assert_eq!(att.pcr2.len(), 48);
                assert_eq!(att.pcr0[0], 0);
                assert_eq!(att.pcr1[0], 1);
                assert_eq!(att.pcr2[0], 2);
                assert_eq!(att.enclave_pubkey.len(), 32);
                assert_eq!(att.timestamp, 1234567890);
            }
            _ => panic!("expected Announce"),
        }
    }

    #[test]
    fn test_descriptor_nack_serialization() {
        let payload = DescriptorNackPayload::new([5u8; 32], [6u8; 32], "policy hash mismatch");
        let msg = KfpMessage::DescriptorNack(payload);

        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::DescriptorNack(p) => {
                assert_eq!(p.session_id, [5u8; 32]);
                assert_eq!(p.group_pubkey, [6u8; 32]);
                assert_eq!(p.reason, "policy hash mismatch");
            }
            _ => panic!("expected DescriptorNack"),
        }
    }

    #[test]
    fn test_descriptor_nack_reason_too_long() {
        let payload = DescriptorNackPayload::new(
            [1u8; 32],
            [2u8; 32],
            &"a".repeat(MAX_NACK_REASON_LENGTH + 1),
        );
        let msg = KfpMessage::DescriptorNack(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_descriptor_nack_reason_empty() {
        let mut payload = DescriptorNackPayload::new([1u8; 32], [2u8; 32], "placeholder");
        payload.reason = String::new();
        let msg = KfpMessage::DescriptorNack(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_descriptor_finalize_contributions_roundtrip() {
        use std::collections::BTreeMap;

        let xpub_a = "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxy5eYgMRkvksmGH3BPAxxxxxxxxxxxxxxxAAAAAAAAAAAA";
        let xpub_b = "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxy5eYgMRkvksmGH3BPAxxxxxxxxxxxxxxxBBBBBBBBBBBB";

        let mut contributions = BTreeMap::new();
        contributions.insert(
            1,
            crate::descriptor_session::XpubContribution {
                account_xpub: xpub_a.to_string(),
                fingerprint: "aabbccdd".to_string(),
            },
        );
        contributions.insert(
            3,
            crate::descriptor_session::XpubContribution {
                account_xpub: xpub_b.to_string(),
                fingerprint: "11223344".to_string(),
            },
        );

        let payload = DescriptorFinalizePayload::new(
            [1u8; 32],
            [2u8; 32],
            &format!("wsh(sortedmulti(2,[aabbccdd]{xpub_a}/0/*,[11223344]{xpub_b}/0/*))"),
            &format!("wsh(sortedmulti(2,[aabbccdd]{xpub_a}/1/*,[11223344]{xpub_b}/1/*))"),
            [3u8; 32],
            contributions,
        );
        let msg = KfpMessage::DescriptorFinalize(payload);
        let json = msg.to_json().unwrap();

        assert!(json.contains("\"1\""));
        assert!(json.contains("\"3\""));

        let parsed = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::DescriptorFinalize(p) => {
                assert!(p.contributions.contains_key(&1));
                assert!(p.contributions.contains_key(&3));
                assert_eq!(p.contributions[&1].fingerprint, "aabbccdd");
                assert_eq!(p.contributions[&3].fingerprint, "11223344");
            }
            _ => panic!("expected DescriptorFinalize"),
        }
    }

    #[test]
    fn test_descriptor_finalize_contribution_index_zero() {
        use std::collections::BTreeMap;
        let mut contributions = BTreeMap::new();
        contributions.insert(
            0,
            crate::descriptor_session::XpubContribution {
                account_xpub: "xpub6ABC".to_string(),
                fingerprint: "aabbccdd".to_string(),
            },
        );
        let payload = DescriptorFinalizePayload::new(
            [1u8; 32],
            [2u8; 32],
            "desc",
            "desc",
            [3u8; 32],
            contributions,
        );
        let msg = KfpMessage::DescriptorFinalize(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_descriptor_finalize_contribution_index_exceeds_max() {
        use std::collections::BTreeMap;
        let mut contributions = BTreeMap::new();
        contributions.insert(
            MAX_PARTICIPANTS as u16 + 1,
            crate::descriptor_session::XpubContribution {
                account_xpub: "xpub6ABC".to_string(),
                fingerprint: "aabbccdd".to_string(),
            },
        );
        let payload = DescriptorFinalizePayload::new(
            [1u8; 32],
            [2u8; 32],
            "desc",
            "desc",
            [3u8; 32],
            contributions,
        );
        let msg = KfpMessage::DescriptorFinalize(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_psbt_propose_roundtrip() {
        let payload = PsbtProposePayload::new(
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            1,
            vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x01],
            1500,
            2,
            Timestamp::now().as_secs(),
        )
        .with_expected_signers(vec![1, 2, 3])
        .with_expected_fingerprints(vec!["aabbccdd".into()])
        .with_timeout(1200);

        let msg = KfpMessage::PsbtPropose(payload);
        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::PsbtPropose(p) => {
                assert_eq!(p.session_id, [1u8; 32]);
                assert_eq!(p.tier_index, 1);
                assert_eq!(p.required_threshold, 2);
                assert_eq!(p.fee_sats, 1500);
                assert_eq!(p.psbt, vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x01]);
                assert_eq!(p.expected_signers, vec![1, 2, 3]);
                assert_eq!(p.expected_fingerprints, vec!["aabbccdd".to_string()]);
                assert_eq!(p.timeout_secs, Some(1200));
            }
            _ => panic!("expected PsbtPropose"),
        }
    }

    #[test]
    fn test_psbt_propose_rejects_empty_psbt() {
        let mut payload = PsbtProposePayload::new(
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            0,
            vec![0x70, 0x73, 0x62, 0x74, 0xff],
            0,
            1,
            Timestamp::now().as_secs(),
        )
        .with_expected_signers(vec![1]);
        payload.psbt = Vec::new();
        let msg = KfpMessage::PsbtPropose(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_psbt_propose_rejects_no_signers() {
        let payload = PsbtProposePayload::new(
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            0,
            vec![0x70, 0x73, 0x62, 0x74, 0xff],
            0,
            1,
            Timestamp::now().as_secs(),
        );
        let msg = KfpMessage::PsbtPropose(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_psbt_propose_rejects_bad_fingerprint() {
        let payload = PsbtProposePayload::new(
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            0,
            vec![0x70, 0x73, 0x62, 0x74, 0xff],
            0,
            1,
            Timestamp::now().as_secs(),
        )
        .with_expected_fingerprints(vec!["xyz".into()]);
        let msg = KfpMessage::PsbtPropose(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_psbt_sign_roundtrip() {
        let payload = PsbtSignPayload::new(
            [4u8; 32],
            [5u8; 32],
            Some(2),
            None,
            vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x02],
        );

        let msg = KfpMessage::PsbtSign(payload);
        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::PsbtSign(p) => {
                assert_eq!(p.signer_share_index, Some(2));
                assert_eq!(p.signer_fingerprint, None);
            }
            _ => panic!("expected PsbtSign"),
        }
    }

    #[test]
    fn test_psbt_sign_rejects_missing_signer_identity() {
        let mut payload = PsbtSignPayload::new(
            [4u8; 32],
            [5u8; 32],
            None,
            None,
            vec![0x70, 0x73, 0x62, 0x74, 0xff],
        );
        payload.signer_share_index = None;
        payload.signer_fingerprint = None;
        let msg = KfpMessage::PsbtSign(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_psbt_finalize_roundtrip_with_tx() {
        let payload = PsbtFinalizePayload::new(
            [6u8; 32],
            [7u8; 32],
            vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x09],
        )
        .with_final_tx(vec![0x02, 0x00, 0x00, 0x00], [0xab; 32]);

        let msg = KfpMessage::PsbtFinalize(payload);
        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();

        match parsed {
            KfpMessage::PsbtFinalize(p) => {
                assert_eq!(p.session_id, [6u8; 32]);
                assert!(p.final_tx.is_some());
                assert_eq!(p.txid, Some([0xab; 32]));
            }
            _ => panic!("expected PsbtFinalize"),
        }
    }

    #[test]
    fn test_psbt_finalize_roundtrip_without_tx() {
        let payload = PsbtFinalizePayload::new(
            [6u8; 32],
            [7u8; 32],
            vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x09],
        );

        let msg = KfpMessage::PsbtFinalize(payload);
        let json = msg.to_json().unwrap();
        assert!(!json.contains("final_tx"));

        let parsed = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::PsbtFinalize(p) => {
                assert!(p.final_tx.is_none());
                assert!(p.txid.is_none());
            }
            _ => panic!("expected PsbtFinalize"),
        }
    }

    #[test]
    fn test_psbt_abort_roundtrip() {
        let payload = PsbtAbortPayload::new([8u8; 32], [9u8; 32], "user cancelled");
        let msg = KfpMessage::PsbtAbort(payload);
        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::PsbtAbort(p) => {
                assert_eq!(p.reason, "user cancelled");
            }
            _ => panic!("expected PsbtAbort"),
        }
    }

    #[test]
    fn test_psbt_abort_empty_reason_rejected() {
        let mut payload = PsbtAbortPayload::new([8u8; 32], [9u8; 32], "placeholder");
        payload.reason = String::new();
        let msg = KfpMessage::PsbtAbort(payload);
        assert!(msg.validate().is_err());
    }

    #[test]
    fn test_psbt_message_types() {
        assert_eq!(
            KfpMessage::PsbtPropose(PsbtProposePayload::new(
                [0u8; 32],
                [0u8; 32],
                [0u8; 32],
                0,
                vec![1],
                0,
                1,
                0,
            ))
            .message_type(),
            "psbt_propose"
        );
        assert_eq!(
            KfpMessage::PsbtSign(PsbtSignPayload::new(
                [0u8; 32],
                [0u8; 32],
                Some(1),
                None,
                vec![1],
            ))
            .message_type(),
            "psbt_sign"
        );
        assert_eq!(
            KfpMessage::PsbtFinalize(PsbtFinalizePayload::new([0u8; 32], [0u8; 32], vec![1],))
                .message_type(),
            "psbt_finalize"
        );
        assert_eq!(
            KfpMessage::PsbtAbort(PsbtAbortPayload::new([0u8; 32], [0u8; 32], "x")).message_type(),
            "psbt_abort"
        );
    }

    #[test]
    fn test_announce_without_attestation_serialization() {
        let payload = AnnouncePayload::new([1u8; 32], 1, [2u8; 33], [3u8; 64], 1234567890);
        let msg = KfpMessage::Announce(payload);

        let json = msg.to_json().unwrap();
        assert!(!json.contains("attestation"));

        let parsed: KfpMessage = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::Announce(p) => {
                assert!(p.attestation.is_none());
            }
            _ => panic!("expected Announce"),
        }
    }

    #[test]
    fn test_sign_request_without_nonce_refs_omits_field() {
        let payload =
            SignRequestPayload::new([1u8; 32], [2u8; 32], b"msg".to_vec(), "raw", vec![1, 3]);
        let msg = KfpMessage::SignRequest(payload);
        let json = msg.to_json().unwrap();
        // Wire compatibility: absent refs are not serialized.
        assert!(!json.contains("nonce_refs"));
    }

    #[test]
    fn test_sign_request_legacy_json_deserializes() {
        // A payload produced by a peer predating nonce pre-exchange has no
        // `nonce_refs` field at all; it must still parse to an empty list.
        let legacy = r#"{"type":"sign_request","session_id":"0101010101010101010101010101010101010101010101010101010101010101","group_pubkey":"0202020202020202020202020202020202020202020202020202020202020202","message":"6d7367","message_type":"raw","participants":[1,3],"created_at":1700000000}"#;
        let parsed = KfpMessage::from_json(legacy).unwrap();
        match parsed {
            KfpMessage::SignRequest(p) => assert!(p.nonce_refs.is_empty()),
            _ => panic!("expected SignRequest"),
        }
    }

    #[test]
    fn test_sign_request_with_nonce_refs_roundtrip() {
        let refs = vec![
            NonceRef {
                share_index: 1,
                nonce_id: [9u8; 32],
                commitment: vec![1, 2, 3],
            },
            NonceRef {
                share_index: 3,
                nonce_id: [0u8; 32],
                commitment: vec![4, 5, 6],
            },
        ];
        let payload =
            SignRequestPayload::new([1u8; 32], [2u8; 32], b"msg".to_vec(), "raw", vec![1, 3])
                .with_nonce_refs(refs.clone());
        let msg = KfpMessage::SignRequest(payload);
        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::SignRequest(p) => assert_eq!(p.nonce_refs, refs),
            _ => panic!("expected SignRequest"),
        }
    }

    #[test]
    fn test_nonce_commitment_roundtrip() {
        let payload = NonceCommitmentPayload::new(
            [7u8; 32],
            2,
            vec![PreExchangedCommitment {
                nonce_id: [5u8; 32],
                commitment: vec![1, 2, 3, 4],
            }],
        );
        let msg = KfpMessage::NonceCommitment(payload);
        assert_eq!(msg.message_type(), "nonce_commitment");
        assert_eq!(msg.group_pubkey(), Some(&[7u8; 32]));
        assert_eq!(msg.session_id(), None);

        let json = msg.to_json().unwrap();
        let parsed = KfpMessage::from_json(&json).unwrap();
        match parsed {
            KfpMessage::NonceCommitment(p) => {
                assert_eq!(p.share_index, 2);
                assert_eq!(p.commitments.len(), 1);
                assert_eq!(p.commitments[0].nonce_id, [5u8; 32]);
            }
            _ => panic!("expected NonceCommitment"),
        }
    }

    #[test]
    fn test_nonce_commitment_rejects_zero_share_index() {
        let payload = NonceCommitmentPayload::new([7u8; 32], 0, vec![]);
        assert!(KfpMessage::NonceCommitment(payload).validate().is_err());
    }

    #[test]
    fn test_nonce_commitment_rejects_too_many() {
        let commitments = (0..(MAX_NONCE_COMMITMENTS + 1))
            .map(|_| PreExchangedCommitment {
                nonce_id: [1u8; 32],
                commitment: vec![1],
            })
            .collect();
        let payload = NonceCommitmentPayload::new([7u8; 32], 1, commitments);
        assert!(KfpMessage::NonceCommitment(payload).validate().is_err());
    }
}
