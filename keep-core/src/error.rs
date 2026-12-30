// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Error types for keep-core operations.
use std::collections::BTreeMap;
use thiserror::Error;

/// Machine-readable error codes for programmatic handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ErrorCode {
    E1001,
    E1002,
    E1003,
    E1004,
    E1005,
    E1006,
    E1007,
    E1008,
    E1009,
    E1010,
    E2001,
    E2002,
    E2003,
    E2004,
    E2005,
    E2006,
    E3001,
    E3002,
    E3003,
    E3004,
    E3005,
    E3006,
    E3007,
    E3008,
    E3009,
    E4001,
    E4002,
    E4003,
    E4004,
    E4005,
    E4006,
    E4007,
    E4008,
    E4009,
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Storage operation errors.
#[derive(Error, Debug)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum StorageError {
    #[error("[{code}] File not found")]
    FileNotFound { code: ErrorCode, path: String },
    #[error("[{code}] File already exists")]
    FileAlreadyExists { code: ErrorCode, path: String },
    #[error("[{code}] Permission denied")]
    PermissionDenied { code: ErrorCode, path: String },
    #[error("[{code}] Invalid file format: {reason}")]
    InvalidFormat { code: ErrorCode, reason: String },
    #[error("[{code}] Database error: {message}")]
    Database { code: ErrorCode, message: String },
    #[error("[{code}] IO error: {message}")]
    Io { code: ErrorCode, message: String },
    #[error("[{code}] Home directory not found")]
    HomeNotFound { code: ErrorCode },
    #[error("[{code}] Migration failed: {message}")]
    Migration { code: ErrorCode, message: String },
    #[error("[{code}] Serialization failed: {message}")]
    Serialization { code: ErrorCode, message: String },
    #[error("[{code}] Hidden volume full")]
    HiddenVolumeFull { code: ErrorCode },
}

#[allow(missing_docs)]
impl StorageError {
    pub fn file_not_found(path: impl Into<String>) -> Self {
        Self::FileNotFound {
            code: ErrorCode::E1001,
            path: path.into(),
        }
    }

    pub fn file_already_exists(path: impl Into<String>) -> Self {
        Self::FileAlreadyExists {
            code: ErrorCode::E1002,
            path: path.into(),
        }
    }

    pub fn permission_denied(path: impl Into<String>) -> Self {
        Self::PermissionDenied {
            code: ErrorCode::E1003,
            path: path.into(),
        }
    }

    pub fn invalid_format(reason: impl Into<String>) -> Self {
        Self::InvalidFormat {
            code: ErrorCode::E1004,
            reason: reason.into(),
        }
    }

    pub fn corrupted(message: impl Into<String>) -> Self {
        Self::invalid_format(message)
    }

    pub fn database(message: impl Into<String>) -> Self {
        Self::Database {
            code: ErrorCode::E1005,
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::Io {
            code: ErrorCode::E1006,
            message: message.into(),
        }
    }

    pub fn home_not_found() -> Self {
        Self::HomeNotFound {
            code: ErrorCode::E1007,
        }
    }

    pub fn migration(message: impl Into<String>) -> Self {
        Self::Migration {
            code: ErrorCode::E1008,
            message: message.into(),
        }
    }

    pub fn serialization(message: impl Into<String>) -> Self {
        Self::Serialization {
            code: ErrorCode::E1009,
            message: message.into(),
        }
    }

    pub fn hidden_volume_full() -> Self {
        Self::HiddenVolumeFull {
            code: ErrorCode::E1010,
        }
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::FileNotFound { code, .. }
            | Self::FileAlreadyExists { code, .. }
            | Self::PermissionDenied { code, .. }
            | Self::InvalidFormat { code, .. }
            | Self::Database { code, .. }
            | Self::Io { code, .. }
            | Self::HomeNotFound { code }
            | Self::Migration { code, .. }
            | Self::Serialization { code, .. }
            | Self::HiddenVolumeFull { code } => *code,
        }
    }

    pub fn path(&self) -> Option<&str> {
        match self {
            Self::FileNotFound { path, .. }
            | Self::FileAlreadyExists { path, .. }
            | Self::PermissionDenied { path, .. } => Some(path.as_str()),
            _ => None,
        }
    }
}

/// Cryptographic operation errors.
#[derive(Error, Debug)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum CryptoError {
    #[error("[{code}] Encryption failed: {message}")]
    Encryption { code: ErrorCode, message: String },
    #[error("[{code}] Decryption failed: {message}")]
    Decryption { code: ErrorCode, message: String },
    #[error("[{code}] Invalid key: {message}")]
    InvalidKey { code: ErrorCode, message: String },
    #[error("[{code}] Key derivation failed: {message}")]
    KeyDerivation { code: ErrorCode, message: String },
    #[error("[{code}] Signature verification failed: {message}")]
    SignatureVerification { code: ErrorCode, message: String },
    #[error("[{code}] Invalid signature: {message}")]
    InvalidSignature { code: ErrorCode, message: String },
}

#[allow(missing_docs)]
impl CryptoError {
    pub fn encryption(message: impl Into<String>) -> Self {
        Self::Encryption {
            code: ErrorCode::E2001,
            message: message.into(),
        }
    }

    pub fn decryption(message: impl Into<String>) -> Self {
        Self::Decryption {
            code: ErrorCode::E2002,
            message: message.into(),
        }
    }

    pub fn invalid_key(message: impl Into<String>) -> Self {
        Self::InvalidKey {
            code: ErrorCode::E2003,
            message: message.into(),
        }
    }

    pub fn key_derivation(message: impl Into<String>) -> Self {
        Self::KeyDerivation {
            code: ErrorCode::E2004,
            message: message.into(),
        }
    }

    pub fn kdf(message: impl Into<String>) -> Self {
        Self::key_derivation(message)
    }

    pub fn signature_verification(message: impl Into<String>) -> Self {
        Self::SignatureVerification {
            code: ErrorCode::E2005,
            message: message.into(),
        }
    }

    pub fn invalid_signature(message: impl Into<String>) -> Self {
        Self::InvalidSignature {
            code: ErrorCode::E2006,
            message: message.into(),
        }
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Encryption { code, .. }
            | Self::Decryption { code, .. }
            | Self::InvalidKey { code, .. }
            | Self::KeyDerivation { code, .. }
            | Self::SignatureVerification { code, .. }
            | Self::InvalidSignature { code, .. } => *code,
        }
    }
}

/// Why a DKG run ended without a share, for the causes a user can act on.
#[derive(Error, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DkgFailure {
    /// A participant's device runs another DKG wire version.
    #[error(
        "participant {participant} runs DKG version {theirs} and this device runs version \
         {ours}; update Keep on every device and start again"
    )]
    VersionMismatch {
        /// The participant's index.
        participant: u16,
        /// The version the participant's package carries.
        theirs: u8,
        /// The version this device speaks.
        ours: u8,
    },
    /// A participant chose the legacy wallet chaincode and this device did not.
    #[error(
        "participant {participant} started this DKG with the legacy wallet chaincode, which \
         shows the wallet to anyone who knows the group's public key; every participant must \
         start again without it"
    )]
    PeerChoseLegacyChaincode {
        /// The participant's index.
        participant: u16,
    },
    /// This device chose the legacy wallet chaincode and a participant did not.
    #[error(
        "this device started the DKG with the legacy wallet chaincode and participant \
         {participant} did not; start again without it, or with it on every device if no phone \
         takes part"
    )]
    OnlyWeChoseLegacyChaincode {
        /// The participant's index.
        participant: u16,
    },
    /// A round did not complete in time.
    #[error(
        "Timeout: waiting for {waiting_for}{}{}",
        timeout_cause(missing, refused, *send_incomplete),
        others_may_have_finished_note(*others_may_have_finished)
    )]
    TimedOut {
        /// What the round was collecting.
        waiting_for: &'static str,
        /// The participants nothing was accepted from.
        missing: Vec<u16>,
        /// Why a package or confirmation was refused, by the missing participant
        /// that sent it.
        refused: BTreeMap<u16, String>,
        /// No relay ever accepted something this device had to send in the
        /// round, so other participants may be waiting for it.
        send_incomplete: bool,
        /// This device's confirmation was sent, so other participants may have
        /// finished and stored the group without it.
        others_may_have_finished: bool,
    },
    /// The caller canceled the run.
    #[error("canceled by the caller{}", others_may_have_finished_note(*others_may_have_finished))]
    Canceled {
        /// As in [`Self::TimedOut`].
        others_may_have_finished: bool,
    },
    /// The run was aborted after this device sent its confirmation, so other
    /// participants may have finished and stored the group without it.
    #[error("{reason}{}", others_may_have_finished_note(true))]
    AbortedAfterConfirming {
        /// What went wrong.
        reason: String,
    },
    /// A participant's confirmation does not match the transcript this device
    /// derived. A relay or a participant sent different packages to different
    /// devices, the participant confirmed falsely, or its messages are copies
    /// from an earlier run. Nothing here tells which.
    #[error(
        "the confirmation from participant {participant} does not match this device's DKG \
         transcript, which does not show who is at fault{}",
        others_may_have_finished_note(true)
    )]
    TranscriptMismatch {
        /// The index of the participant whose confirmation differs. It is not
        /// necessarily the one at fault.
        participant: u16,
    },
}

fn timeout_cause(
    missing: &[u16],
    refused: &BTreeMap<u16, String>,
    send_incomplete: bool,
) -> String {
    let mut cause = String::new();
    if !missing.is_empty() {
        let missing: Vec<String> = missing.iter().map(u16::to_string).collect();
        cause += &format!(", missing from index {}", missing.join(", "));
    }
    if let Some(reason) = refused.values().next() {
        cause += &format!(" (refused one: {reason})");
    }
    if send_incomplete {
        cause += "; no relay accepted everything this device sent";
    }
    cause
}

fn others_may_have_finished_note(others_may_have_finished: bool) -> &'static str {
    if others_may_have_finished {
        "; other participants may have finished and stored the group, so check them before \
         starting again"
    } else {
        ""
    }
}

#[cfg(test)]
mod dkg_failure_tests {
    use super::*;

    #[test]
    fn a_timeout_names_every_cause_it_knows() {
        let text = |missing: &[u16], refused: &[(u16, &str)], send_incomplete, finished| {
            DkgFailure::TimedOut {
                waiting_for: "x",
                missing: missing.to_vec(),
                refused: refused.iter().map(|(i, r)| (*i, r.to_string())).collect(),
                send_incomplete,
                others_may_have_finished: finished,
            }
            .to_string()
        };
        assert_eq!(
            text(&[2, 3], &[(3, "bad")], false, false),
            "Timeout: waiting for x, missing from index 2, 3 (refused one: bad)"
        );
        assert_eq!(
            text(&[], &[], true, false),
            "Timeout: waiting for x; no relay accepted everything this device sent"
        );
        assert!(text(&[2], &[], false, true).contains("may have finished"));
    }

    #[test]
    fn a_transcript_mismatch_warns_that_others_may_have_finished() {
        let text = DkgFailure::TranscriptMismatch { participant: 2 }.to_string();
        assert!(text.contains("participant 2") && text.contains("may have finished"));
    }
}

/// FROST protocol errors.
#[derive(Error, Debug)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum FrostError {
    #[error("[{code}] Threshold not met: need {needed}, have {available}")]
    ThresholdNotMet {
        code: ErrorCode,
        needed: u16,
        available: u16,
    },
    #[error("[{code}] Invalid share: {message}")]
    InvalidShare { code: ErrorCode, message: String },
    #[error("[{code}] Session error: {message}")]
    Session { code: ErrorCode, message: String },
    #[error("[{code}] Commitment error: {message}")]
    Commitment { code: ErrorCode, message: String },
    #[error("[{code}] Signature aggregation failed: {message}")]
    Aggregation { code: ErrorCode, message: String },
    #[error("[{code}] Invalid configuration: {message}")]
    InvalidConfig { code: ErrorCode, message: String },
    #[error("[{code}] DKG failed: {message}")]
    Dkg { code: ErrorCode, message: String },
    #[error("[{code}] DKG failed: {failure}")]
    DkgFailed {
        code: ErrorCode,
        failure: DkgFailure,
    },
    #[error("[{code}] Duplicate participant: {identifier}")]
    DuplicateParticipant { code: ErrorCode, identifier: u16 },
    #[error("[{code}] Unknown participant: {identifier}")]
    UnknownParticipant { code: ErrorCode, identifier: u16 },
}

#[allow(missing_docs)]
impl FrostError {
    pub fn threshold_not_met(needed: u16, available: u16) -> Self {
        Self::ThresholdNotMet {
            code: ErrorCode::E3001,
            needed,
            available,
        }
    }

    pub fn invalid_share(message: impl Into<String>) -> Self {
        Self::InvalidShare {
            code: ErrorCode::E3002,
            message: message.into(),
        }
    }

    pub fn session(message: impl Into<String>) -> Self {
        Self::Session {
            code: ErrorCode::E3003,
            message: message.into(),
        }
    }

    pub fn commitment(message: impl Into<String>) -> Self {
        Self::Commitment {
            code: ErrorCode::E3004,
            message: message.into(),
        }
    }

    pub fn aggregation(message: impl Into<String>) -> Self {
        Self::Aggregation {
            code: ErrorCode::E3005,
            message: message.into(),
        }
    }

    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::InvalidConfig {
            code: ErrorCode::E3006,
            message: message.into(),
        }
    }

    pub fn dkg(message: impl Into<String>) -> Self {
        Self::Dkg {
            code: ErrorCode::E3007,
            message: message.into(),
        }
    }

    pub fn dkg_failed(failure: DkgFailure) -> Self {
        Self::DkgFailed {
            code: ErrorCode::E3007,
            failure,
        }
    }

    pub fn duplicate_participant(identifier: u16) -> Self {
        Self::DuplicateParticipant {
            code: ErrorCode::E3008,
            identifier,
        }
    }

    pub fn unknown_participant(identifier: u16) -> Self {
        Self::UnknownParticipant {
            code: ErrorCode::E3009,
            identifier,
        }
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::ThresholdNotMet { code, .. }
            | Self::InvalidShare { code, .. }
            | Self::Session { code, .. }
            | Self::Commitment { code, .. }
            | Self::Aggregation { code, .. }
            | Self::InvalidConfig { code, .. }
            | Self::Dkg { code, .. }
            | Self::DkgFailed { code, .. }
            | Self::DuplicateParticipant { code, .. }
            | Self::UnknownParticipant { code, .. } => *code,
        }
    }
}

/// Network operation errors.
#[derive(Error, Debug)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum NetworkError {
    #[error("[{code}] Connection failed: {message}")]
    Connection { code: ErrorCode, message: String },
    #[error("[{code}] Relay error: {message}")]
    Relay { code: ErrorCode, message: String },
    #[error("[{code}] Request failed: {message}")]
    Request { code: ErrorCode, message: String },
    #[error("[{code}] Response error: {message}")]
    Response { code: ErrorCode, message: String },
    #[error("[{code}] Timeout: {message}")]
    Timeout { code: ErrorCode, message: String },
    #[error("[{code}] Attestation failed: {message}")]
    Attestation { code: ErrorCode, message: String },
    #[error("[{code}] Subscribe failed: {message}")]
    Subscribe { code: ErrorCode, message: String },
    #[error("[{code}] Publish failed: {message}")]
    Publish { code: ErrorCode, message: String },
    #[error("[{code}] Warden error: {message}")]
    Warden { code: ErrorCode, message: String },
}

#[allow(missing_docs)]
impl NetworkError {
    pub fn connection(message: impl Into<String>) -> Self {
        Self::Connection {
            code: ErrorCode::E4001,
            message: message.into(),
        }
    }

    pub fn relay(message: impl Into<String>) -> Self {
        Self::Relay {
            code: ErrorCode::E4002,
            message: message.into(),
        }
    }

    pub fn request(message: impl Into<String>) -> Self {
        Self::Request {
            code: ErrorCode::E4003,
            message: message.into(),
        }
    }

    pub fn response(message: impl Into<String>) -> Self {
        Self::Response {
            code: ErrorCode::E4004,
            message: message.into(),
        }
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::Timeout {
            code: ErrorCode::E4005,
            message: message.into(),
        }
    }

    pub fn attestation(message: impl Into<String>) -> Self {
        Self::Attestation {
            code: ErrorCode::E4006,
            message: message.into(),
        }
    }

    pub fn subscribe(message: impl Into<String>) -> Self {
        Self::Subscribe {
            code: ErrorCode::E4007,
            message: message.into(),
        }
    }

    pub fn publish(message: impl Into<String>) -> Self {
        Self::Publish {
            code: ErrorCode::E4008,
            message: message.into(),
        }
    }

    pub fn warden(message: impl Into<String>) -> Self {
        Self::Warden {
            code: ErrorCode::E4009,
            message: message.into(),
        }
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Connection { code, .. }
            | Self::Relay { code, .. }
            | Self::Request { code, .. }
            | Self::Response { code, .. }
            | Self::Timeout { code, .. }
            | Self::Attestation { code, .. }
            | Self::Subscribe { code, .. }
            | Self::Publish { code, .. }
            | Self::Warden { code, .. } => *code,
        }
    }
}

/// Keep operation errors.
#[derive(Error, Debug)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum KeepError {
    #[error("Invalid password")]
    InvalidPassword,
    #[error("Rate limited after repeated unlock failures; try again in {0}s. Exponential backoff is active (1s, 2s, 4s, ..., capped at 300s).")]
    RateLimited(u64),
    #[error("Decryption failed - wrong password or corrupted data")]
    DecryptionFailed,
    #[error("Key not found: {0}")]
    KeyNotFound(String),
    #[error("Key already exists: {0}")]
    KeyAlreadyExists(String),
    #[error("Invalid mnemonic: {0}")]
    InvalidMnemonic(String),
    #[error("Invalid nsec format")]
    InvalidNsec,
    #[error("Invalid npub: {0}")]
    InvalidNpub(String),
    #[error("Keyring full (max {0} keys)")]
    KeyringFull(usize),
    #[error("Keep is locked")]
    Locked,
    #[error("Keep already exists at {0}")]
    AlreadyExists(String),
    #[error("Keep not found at {0}")]
    NotFound(String),
    #[error("Invalid network: {0}")]
    InvalidNetwork(String),
    #[error("Rotation failed: {0}")]
    RotationFailed(String),
    /// Audit-log write failed for a security-critical event. Distinct from
    /// best-effort audit failures (those are only warn-logged): operations
    /// that return this variant performed their side effect (e.g. password /
    /// data-key rotation) but the audit entry could not be persisted, so the
    /// operation is observable only via this error.
    #[error("Audit write failed: {0}")]
    AuditWriteFailed(String),
    #[error("Encryption error: {0}")]
    Encryption(String),
    /// The RNG behind a secret failed its health check, and what was built
    /// from the draw was dropped rather than returned. Its own variant rather
    /// than `Encryption`, so a caller can tell a bad source from a bad
    /// ciphertext, and one that holds signing state can stop on `Degraded`.
    #[error(transparent)]
    Entropy(#[from] crate::entropy::EntropyHealthError),
    #[error("Database error: {0}")]
    Database(String),
    /// The vault's redb file is already opened (exclusive lock) by another
    /// process, typically a running `keep serve` daemon. Distinct from `Database`
    /// so read-only CLI commands can detect it and route through the daemon's
    /// inspect socket instead of failing (#533). The payload is a
    /// ready-to-display hint.
    #[error("{0}")]
    VaultAlreadyOpen(String),
    #[error("Migration error: {0}")]
    Migration(String),
    #[error("Home directory not found")]
    HomeNotFound,
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
    #[error("User rejected operation")]
    UserRejected,
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Not implemented: {0}")]
    NotImplemented(String),
    #[error("Runtime error: {0}")]
    Runtime(String),
    #[error("Configuration error: {0}")]
    Config(String),
    #[error("FROST error: {0}")]
    Frost(String),
    #[error(transparent)]
    StorageErr(#[from] StorageError),
    #[error(transparent)]
    CryptoErr(#[from] CryptoError),
    #[error(transparent)]
    FrostErr(#[from] FrostError),
    #[error(transparent)]
    NetworkErr(#[from] NetworkError),
    #[error("Serialization error: {0}")]
    Serialization(#[from] bincode::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Capacity exceeded: {0}")]
    CapacityExceeded(String),
    #[error("{0}")]
    Other(String),
}

#[allow(missing_docs)]
impl KeepError {
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::StorageErr(e) => Some(e.code()),
            Self::CryptoErr(e) => Some(e.code()),
            Self::FrostErr(e) => Some(e.code()),
            Self::NetworkErr(e) => Some(e.code()),
            _ => None,
        }
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::PermissionDenied(msg.into())
    }

    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }

    pub fn not_implemented(msg: impl Into<String>) -> Self {
        Self::NotImplemented(msg.into())
    }

    pub fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }

    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
}

impl From<redb::DatabaseError> for KeepError {
    fn from(e: redb::DatabaseError) -> Self {
        KeepError::Database(e.to_string())
    }
}

impl From<redb::TransactionError> for KeepError {
    fn from(e: redb::TransactionError) -> Self {
        KeepError::Database(e.to_string())
    }
}

impl From<redb::TableError> for KeepError {
    fn from(e: redb::TableError) -> Self {
        KeepError::Database(e.to_string())
    }
}

impl From<redb::StorageError> for KeepError {
    fn from(e: redb::StorageError) -> Self {
        KeepError::Database(e.to_string())
    }
}

impl From<redb::CommitError> for KeepError {
    fn from(e: redb::CommitError) -> Self {
        KeepError::Database(e.to_string())
    }
}

/// Result type alias for Keep operations.
pub type Result<T> = std::result::Result<T, KeepError>;
