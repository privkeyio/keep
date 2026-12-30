// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use thiserror::Error;

fn others_may_hold_group(may: bool) -> &'static str {
    if may {
        ". Other devices may have saved the group, so check them before starting again"
    } else {
        ""
    }
}

#[derive(Debug, Error, uniffi::Error)]
pub enum KeepMobileError {
    #[error("Not initialized - call initialize() first")]
    NotInitialized,

    #[error("Request not found")]
    RequestNotFound,

    #[error("Invalid session ID")]
    InvalidSession,

    #[error("Biometric authentication required")]
    BiometricRequired,

    #[error("Biometric authentication failed")]
    BiometricFailed,

    #[error("Storage error")]
    StorageError { msg: String },

    #[error("Key not found in storage")]
    StorageNotFound,

    #[error("Network error")]
    NetworkError { msg: String },

    #[error("FROST error")]
    FrostError { msg: String },

    #[error("Invalid share data")]
    InvalidShare { msg: String },

    #[error("Too many pending requests")]
    TooManyPendingRequests,

    #[error("Request timed out")]
    Timeout,

    #[error("Invalid relay URL")]
    InvalidRelayUrl { msg: String },

    #[error("Initialization failed")]
    InitializationFailed { msg: String },

    #[error("Operation not supported")]
    NotSupported { msg: String },

    #[error("Serialization error")]
    Serialization { msg: String },

    #[error("Invalid input: {msg}")]
    InvalidInput { msg: String },

    #[error("Pubkey mismatch")]
    PubkeyMismatch,

    #[error("Rate limited")]
    RateLimited,

    #[error("Invalid timestamp")]
    InvalidTimestamp,

    #[error("PSBT error")]
    PsbtError { msg: String },

    #[error("Policy violation: {reason}")]
    PolicyViolation { reason: String },

    #[error("Invalid policy bundle")]
    InvalidPolicy { msg: String },

    #[error("Policy signature verification failed")]
    PolicySignatureInvalid,

    #[error("Backup error: {msg}")]
    BackupError { msg: String },

    #[error("Encryption error: {msg}")]
    EncryptionError { msg: String },

    #[error("Certificate pin mismatch")]
    CertificatePinMismatch {
        hostname: String,
        expected: String,
        actual: String,
    },

    /// An import found this key already stored.
    #[error("This key is already stored")]
    KeyAlreadyStored,

    /// An import found this exact share already stored.
    #[error("This share is already stored")]
    ShareAlreadyStored,

    /// An import found another share of the same group already stored.
    #[error("Another share of this group is already stored")]
    GroupShareAlreadyStored,

    /// The BIP-86 wallet versions stored here for `group_pubkey` (hex) do not
    /// fit the wallet chain of the share or key being stored, or of the share
    /// already held when splitting, or do not fit together. Nothing was
    /// written, and trying again fails the same way.
    ///
    /// This does not say which side is wrong. A forged or outdated share or
    /// backup is refused the same way as a good one beside a bad stored wallet,
    /// so an app must not offer deleting the wallet as the default fix. A share
    /// or backup on the stored wallet's chain needs no delete, unless the
    /// stored versions do not fit together.
    /// `wallet_descriptor_delete` removes every stored version while
    /// `wallet_descriptor_export` returns only the latest, and a deleted version
    /// can be the only record of a chain holding funds. After a delete,
    /// `frost_split` with no share of the group stored here draws a new random
    /// chain, which does not find funds on the old one.
    #[error("The wallet stored for this group and this share or key are not on one wallet chain")]
    WalletChainMismatch { group_pubkey: String },

    /// A DKG participant's device runs a version of Keep that cannot run a DKG
    /// with this one. Every device needs updating before starting again.
    #[error("Participant {participant} runs another version of Keep; update every device")]
    DkgVersionMismatch { participant: u16 },

    /// A DKG participant chose the legacy wallet chaincode, which this device
    /// cannot join. The group must be started again without that option.
    #[error("Participant {participant} started a group this device cannot join")]
    DkgLegacyChaincode { participant: u16 },

    /// A DKG round did not complete in time. `missing` lists the participants
    /// nothing was accepted from, and `refused` those of them a package or
    /// confirmation was refused from: an invalid one, one from another version
    /// of Keep, or a copy from an earlier run. With `send_incomplete`, no relay
    /// accepted something this device had to send, so the others may be waiting
    /// for it.
    /// With `others_may_have_finished`, other devices may have stored the group
    /// although this one holds no share of it. Otherwise no device stored
    /// anything.
    #[error(
        "{}{}",
        match (missing.is_empty(), send_incomplete) {
            (true, _) => "No relay accepted everything this device sent",
            (false, false) => "The other devices did not all answer in time",
            (false, true) => {
                "The other devices did not all answer in time, and no relay accepted everything \
                 this device sent"
            }
        },
        others_may_hold_group(*others_may_have_finished)
    )]
    DkgTimedOut {
        missing: Vec<u16>,
        refused: Vec<u16>,
        send_incomplete: bool,
        others_may_have_finished: bool,
    },

    /// `frost_cancel_dkg` ended the run. `others_may_have_finished` is as in
    /// `DkgTimedOut`.
    #[error("Group creation was canceled{}", others_may_hold_group(*others_may_have_finished))]
    DkgCanceled { others_may_have_finished: bool },

    /// A DKG failed after this device confirmed it, so other devices may have
    /// stored the group although this one could not finish saving its share.
    #[error(
        "Group creation failed on this device: {msg}{}",
        others_may_hold_group(true)
    )]
    DkgAbortedAfterConfirming { msg: String },

    /// The confirmation from `participant` does not match the DKG transcript
    /// this device derived. This device stored nothing, but other devices may
    /// have stored the group. A relay or any participant can cause this, so
    /// `participant` is not necessarily the one at fault.
    #[error(
        "The confirmation from participant {participant} does not match this device's group setup{}",
        others_may_hold_group(true)
    )]
    DkgTranscriptMismatch { participant: u16 },

    /// No relay of a DKG could be reached. The run did not start, so it can be
    /// retried with the same roster.
    #[error("No relay could be reached")]
    DkgNoRelayReachable,

    /// A DKG relay passed the check before the run but no secure connection to
    /// one could then be made: the network dropped, or a relay's certificate or
    /// pin was refused. Nothing was sent, but this device's key for the run is
    /// spent, so a retry needs `frost_dkg_begin` and a new roster.
    #[error("No secure connection to a relay could be made")]
    DkgRelayConnectionFailed,

    /// A bunker config listed more authorized clients than the signer holds.
    #[error("At most {max} clients can be authorized")]
    TooManyAuthorizedClients { max: u32 },

    /// A call that needs the running bunker found it stopped.
    #[error("The bunker is not running; start it first")]
    BunkerNotRunning,

    /// A bunker call was made for settings read before they last changed, or
    /// for an account that is no longer the active one.
    #[error("The bunker settings changed or another account is active; refresh and try again")]
    BunkerConfigChanged,

    /// A client asked to be authorized is already listed or registered.
    #[error("This client is already connected; revoke it to connect it again")]
    AlreadyAuthorized,

    /// The bunker settings from before per-account state are stored but will
    /// not load, which holds the bunker back until they load or
    /// `discard_unreadable_bunker_record` discards them.
    #[error("The bunker settings from before accounts cannot be read")]
    BunkerLegacyRecordUnreadable,

    /// The bunker settings from before per-account state moved, but the
    /// record of the account they moved to will not parse.
    /// `clear_legacy_bunker_owner` removes it.
    #[error("The account the bunker settings from before accounts moved to cannot be read")]
    BunkerLegacyOwnerUnreadable,

    /// A start found the bunker turned off for the account it would serve.
    #[error("The bunker is turned off for this account")]
    BunkerTurnedOff,

    /// A stop came while the bunker was starting, so the start gave up.
    #[error("The bunker was stopped while it was starting")]
    BunkerStoppedWhileStarting,

    /// A start of an account whose revoke or rotation from before accounts
    /// is not applied yet. `adopt_legacy_bunker_marks` applies it.
    #[error("The bunker changes from before accounts are not applied yet")]
    BunkerLegacyMarksPending,

    /// The bunker changes from before accounts are stored but will not load,
    /// which may pass. `reset_unreadable_legacy_marks` replaces them.
    #[error("The bunker changes from before accounts cannot be read")]
    BunkerLegacyMarksUnreadable,

    /// The record of the bunker revokes still owed is stored but will not
    /// load or parse, which may pass. `reset_unreadable_bunker_revokes`
    /// replaces it.
    #[error("The bunker revokes still owed cannot be read")]
    BunkerRevokesUnreadable,

    /// `discard_unreadable_bunker_record` refused to discard the bunker
    /// settings from before per-account state, since another account may own
    /// them. Nothing changed. `reason` says what the user can do first.
    /// Storage faults are `StorageError`, never this.
    #[error("The bunker settings from before accounts were not discarded: {reason}")]
    BunkerDiscardRefused { reason: BunkerDiscardRefusal },
}

/// Why `discard_unreadable_bunker_record` refused, in
/// `KeepMobileError::BunkerDiscardRefused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BunkerDiscardRefusal {
    /// Another account held here may own the settings, so the user selects
    /// that account first.
    OtherAccountHeld,
    /// No account is active and the account the pointer names is set aside,
    /// so the user selects another account or restores it.
    ActiveShareSetAside,
    /// Another set-aside share may own the settings, so the user restores it
    /// first, or selects an account.
    OtherShareSetAside,
    /// The only share set aside still loads and may own the settings, so the
    /// user restores it first.
    RestoreSetAsideFirst,
    /// The only share set aside could not be checked, as when the device
    /// was not authenticated, so the user authenticates and tries again, or
    /// restores it.
    SetAsideShareUnchecked,
    /// The only share set aside is not the one the platform named as
    /// unlocked, as when the shares set aside changed since it read them, or
    /// an account is now active where it named a share for no account, so
    /// the platform reads them again and asks the user again.
    SetAsideShareChanged,
}

impl std::fmt::Display for BunkerDiscardRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OtherAccountHeld => {
                "another account held here may own them, select that account first"
            }
            Self::ActiveShareSetAside => {
                "the active share is set aside, select another account or restore it"
            }
            Self::OtherShareSetAside => {
                "restore the other set-aside share first, or select an account"
            }
            Self::RestoreSetAsideFirst => "the set-aside share still loads, restore it first",
            Self::SetAsideShareUnchecked => {
                "the set-aside share could not be checked, authenticate and try again, or restore it"
            }
            Self::SetAsideShareChanged => {
                "the set-aside share changed, review it and try again"
            }
        })
    }
}

impl From<keep_frost_net::FrostNetError> for KeepMobileError {
    fn from(e: keep_frost_net::FrostNetError) -> Self {
        match e {
            keep_frost_net::FrostNetError::CertificatePinMismatch {
                hostname,
                expected,
                actual,
            } => KeepMobileError::CertificatePinMismatch {
                hostname,
                expected,
                actual,
            },
            keep_frost_net::FrostNetError::Timeout(_) => KeepMobileError::Timeout,
            other => KeepMobileError::NetworkError {
                msg: other.to_string(),
            },
        }
    }
}

impl From<keep_core::error::KeepError> for KeepMobileError {
    fn from(e: keep_core::error::KeepError) -> Self {
        use keep_core::error::{DkgFailure, FrostError, KeepError};
        if let KeepError::FrostErr(FrostError::DkgFailed { failure, .. }) = &e {
            match failure {
                DkgFailure::VersionMismatch { participant, .. } => {
                    return KeepMobileError::DkgVersionMismatch {
                        participant: *participant,
                    }
                }
                DkgFailure::PeerChoseLegacyChaincode { participant } => {
                    return KeepMobileError::DkgLegacyChaincode {
                        participant: *participant,
                    }
                }
                DkgFailure::TimedOut {
                    missing,
                    refused,
                    send_incomplete,
                    others_may_have_finished,
                    ..
                } => {
                    return KeepMobileError::DkgTimedOut {
                        missing: missing.clone(),
                        refused: refused.keys().copied().collect(),
                        send_incomplete: *send_incomplete,
                        others_may_have_finished: *others_may_have_finished,
                    }
                }
                DkgFailure::Canceled {
                    others_may_have_finished,
                } => {
                    return KeepMobileError::DkgCanceled {
                        others_may_have_finished: *others_may_have_finished,
                    }
                }
                DkgFailure::AbortedAfterConfirming { reason } => {
                    return KeepMobileError::DkgAbortedAfterConfirming {
                        msg: reason.clone(),
                    }
                }
                DkgFailure::TranscriptMismatch { participant } => {
                    return KeepMobileError::DkgTranscriptMismatch {
                        participant: *participant,
                    }
                }
                _ => {}
            }
        }
        KeepMobileError::FrostError { msg: e.to_string() }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeepMobileError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        KeepMobileError::FrostError {
            msg: format!("Callback error: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::KeepMobileError;

    #[test]
    fn dkg_failures_keep_their_type_and_details() {
        use keep_core::error::{DkgFailure, FrostError, KeepError};
        let mobile = |f| KeepMobileError::from(KeepError::FrostErr(FrostError::dkg_failed(f)));
        assert!(matches!(
            mobile(DkgFailure::VersionMismatch {
                participant: 2,
                theirs: 1,
                ours: 2
            }),
            KeepMobileError::DkgVersionMismatch { participant: 2 }
        ));
        assert!(matches!(
            mobile(DkgFailure::PeerChoseLegacyChaincode { participant: 3 }),
            KeepMobileError::DkgLegacyChaincode { participant: 3 }
        ));
        for flag in [false, true] {
            assert!(matches!(
                mobile(DkgFailure::TimedOut {
                    waiting_for: "x",
                    missing: vec![2, 3],
                    refused: [(3, "bad".to_string())].into(),
                    send_incomplete: !flag,
                    others_may_have_finished: flag,
                }),
                KeepMobileError::DkgTimedOut { missing, refused, send_incomplete, others_may_have_finished }
                    if missing == [2, 3] && refused == [3] && send_incomplete != flag && others_may_have_finished == flag
            ));
            assert!(matches!(
                mobile(DkgFailure::Canceled {
                    others_may_have_finished: flag
                }),
                KeepMobileError::DkgCanceled { others_may_have_finished }
                    if others_may_have_finished == flag
            ));
        }
        assert!(matches!(
            mobile(DkgFailure::AbortedAfterConfirming { reason: "why".into() }),
            KeepMobileError::DkgAbortedAfterConfirming { msg } if msg == "why"
        ));
        let mismatch = mobile(DkgFailure::TranscriptMismatch { participant: 3 });
        assert!(matches!(
            mismatch,
            KeepMobileError::DkgTranscriptMismatch { participant: 3 }
        ));
        assert!(mismatch.to_string().contains("may have saved the group"));
        for flag in [false, true] {
            let e = KeepMobileError::DkgCanceled {
                others_may_have_finished: flag,
            };
            assert_eq!(e.to_string().contains("may have saved the group"), flag);
        }
        assert!(matches!(
            KeepMobileError::from(KeepError::FrostErr(FrostError::dkg("other"))),
            KeepMobileError::FrostError { .. }
        ));
    }

    #[test]
    fn duplicate_and_limit_refusals_display_their_message() {
        assert_eq!(
            KeepMobileError::KeyAlreadyStored.to_string(),
            "This key is already stored"
        );
        assert_eq!(
            KeepMobileError::ShareAlreadyStored.to_string(),
            "This share is already stored"
        );
        assert_eq!(
            KeepMobileError::GroupShareAlreadyStored.to_string(),
            "Another share of this group is already stored"
        );
        assert_eq!(
            KeepMobileError::TooManyAuthorizedClients { max: 100 }.to_string(),
            "At most 100 clients can be authorized"
        );
        assert_eq!(
            KeepMobileError::BunkerNotRunning.to_string(),
            "The bunker is not running; start it first"
        );
        assert_eq!(
            KeepMobileError::BunkerConfigChanged.to_string(),
            "The bunker settings changed or another account is active; refresh and try again"
        );
        assert_eq!(
            KeepMobileError::AlreadyAuthorized.to_string(),
            "This client is already connected; revoke it to connect it again"
        );
        assert_eq!(
            KeepMobileError::BunkerLegacyRecordUnreadable.to_string(),
            "The bunker settings from before accounts cannot be read"
        );
        assert_eq!(
            KeepMobileError::BunkerLegacyOwnerUnreadable.to_string(),
            "The account the bunker settings from before accounts moved to cannot be read"
        );
        assert_eq!(
            KeepMobileError::BunkerTurnedOff.to_string(),
            "The bunker is turned off for this account"
        );
        assert_eq!(
            KeepMobileError::BunkerStoppedWhileStarting.to_string(),
            "The bunker was stopped while it was starting"
        );
        assert_eq!(
            KeepMobileError::BunkerLegacyMarksPending.to_string(),
            "The bunker changes from before accounts are not applied yet"
        );
        assert_eq!(
            KeepMobileError::BunkerLegacyMarksUnreadable.to_string(),
            "The bunker changes from before accounts cannot be read"
        );
        assert_eq!(
            KeepMobileError::BunkerRevokesUnreadable.to_string(),
            "The bunker revokes still owed cannot be read"
        );
        assert_eq!(
            KeepMobileError::BunkerDiscardRefused {
                reason: super::BunkerDiscardRefusal::RestoreSetAsideFirst
            }
            .to_string(),
            "The bunker settings from before accounts were not discarded: the set-aside share still loads, restore it first"
        );
    }
}
