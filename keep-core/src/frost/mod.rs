// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! FROST threshold signature implementation.
//!
//! This module provides threshold signatures using the FROST protocol,
//! allowing multiple parties to collaboratively sign messages without
//! any single party having access to the complete private key.
pub mod bip32_signing;
mod checked_rng;
mod coordinator;
mod dealer;
pub mod dkg;
mod recover;
mod refresh;
mod share;
mod signing;
pub mod taproot;
mod transport;
mod verifying_set;

#[cfg(feature = "ed25519")]
pub mod ed25519;

#[doc(hidden)]
pub use checked_rng::EntropyHealthError;
pub use checked_rng::{checked_draw, commit_checked, CheckedRng};
pub(crate) use checked_rng::{frozen_positions, pair_looks_random, MAX_FROZEN_POSITIONS};
#[cfg(test)]
pub(crate) use checked_rng::{hamming_distance, MIN_HAMMING};
pub use coordinator::Coordinator;
pub use dealer::{ThresholdConfig, TrustedDealer, WalletChaincode};
pub use recover::recover_nsec;
pub use refresh::refresh_shares;
pub use share::{Ciphersuite, ShareImportWarning, ShareMetadata, SharePackage, StoredShare};
pub use signing::{sign_with_local_shares, SessionState, SigningSession};
pub use transport::{FrostMessage, FrostMessageType, ShareExport};
pub use verifying_set::{
    complete_verifying_shares, completed_pubkey_package, verifying_share_map,
    verifying_share_point, Prediction, VerifyingSetContext,
};
