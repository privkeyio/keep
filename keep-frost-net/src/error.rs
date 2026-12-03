// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use thiserror::Error;

#[derive(Error, Debug)]
pub enum FrostNetError {
    #[error("Attestation verification failed: {0}")]
    Attestation(String),

    #[error("PCR mismatch: PCR{pcr} expected {expected}, got {actual}")]
    PcrMismatch {
        pcr: u32,
        expected: String,
        actual: String,
    },

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Session error: {0}")]
    Session(String),

    #[error("Peer error: {0}")]
    Peer(String),

    #[error("Crypto error: {0}")]
    Crypto(String),

    #[error("Transport error: {0}")]
    Transport(String),

    #[error("Certificate pin mismatch for {hostname}: expected {expected}, got {actual}")]
    CertificatePinMismatch {
        hostname: String,
        expected: String,
        actual: String,
    },

    #[error(
        "No certificate pin recorded for {hostname} and strict pinning is enabled; \
         provision the relay's pin or disable strict pinning"
    )]
    CertificatePinMissing { hostname: String },

    #[error("Timeout: {0}")]
    Timeout(String),

    /// A relay could not be connected to: the resolver failed, the TCP
    /// connect failed, or the SOCKS proxy did. A later attempt may succeed,
    /// unlike a failed TLS handshake or a refused address.
    #[error("Relay unreachable: {0}")]
    RelayUnreachable(String),

    #[error("Not enough peers online: need {needed}, have {available}")]
    InsufficientPeers { needed: usize, available: usize },

    #[error("Session not found: {0}")]
    SessionNotFound(String),

    #[error("Untrusted peer: {0}")]
    UntrustedPeer(String),

    #[error("Policy violation: {0}")]
    PolicyViolation(String),

    #[error("Replay detected: {0}")]
    ReplayDetected(String),

    #[error("Rate limited: {0}")]
    RateLimited(String),

    #[error("Nonce already consumed for session: {0}")]
    NonceConsumed(String),

    #[error("Rehydration limit exceeded: {used}/{max} for session {session_id}")]
    RehydrationLimitExceeded {
        session_id: String,
        used: u16,
        max: u16,
    },

    #[error("Keep error: {0}")]
    Keep(#[from] keep_core::error::KeepError),

    #[error("Nostr error: {0}")]
    Nostr(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, FrostNetError>;
