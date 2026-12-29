// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! In-process DKG (#454) using the standard frost-secp256k1-tr 3-round protocol.
//!
//! `keep frost network dkg` today requires `--hardware <path>` so the private
//! polynomial coefficients live entirely on an attached signer (M5Stack ESP32,
//! etc.). That is safer for production but blocks any user without hardware
//! from participating and blocks CI from exercising DKG end-to-end (#436).
//!
//! [`SoftwareDkgSession`] wraps `frost-secp256k1-tr::keys::dkg::{part1,part2,
//! part3}` behind the same six-step state machine `keep-cli` uses to drive
//! the hardware signer (`init` -> `round1` -> `round1_peer` -> `round2` ->
//! `receive_share` -> `finalize`), so the CLI can dispatch on the presence
//! of `--hardware` without any protocol-level branching.
//!
//! ## Wire compatibility
//!
//! This module speaks a **software-only** wire format ([`SOFTWARE_DKG_VERSION`]
//! is emitted alongside every round1 package). The keep-esp32 firmware ships
//! its own binary format the software side does not know how to parse, and
//! the mirror is also true, so software peers and hardware peers cannot DKG
//! with each other on this branch. Mixed groups must all be one or the
//! other; the CLI marks this explicitly so a bystander does not silently
//! DKG-with-nobody.
//!
//! ## Threat model reminder
//!
//! Software DKG puts every participant's polynomial + coefficient
//! commitments in that participant's process memory for the duration of
//! the run. That is the same trust surface `frost generate` (trusted
//! dealer) has for the full group secret, but SPLIT across the group and
//! reset once `part3` finishes: no single machine ever sees any other
//! participant's polynomial. That is materially better than trusted-dealer,
//! materially worse than hardware DKG. Operators of high-value groups
//! should still prefer hardware; software is here to unblock everyone else
//! and to give CI a real DKG path.
//!
//! ## Wallet chaincode
//!
//! Unless the group is set to [`WalletChaincode::Legacy`], every participant
//! draws 32 random bytes, commits to them in round 1 and reveals them inside
//! the encrypted round-2 packages. The group's chaincode hashes all of them, so
//! no participant can choose it, and an observer who knows the group's public
//! key and saw every broadcast cannot derive it. A share that does not open its
//! sender's commitment is refused, which also refuses a share replayed from an
//! earlier run. The caller must have all participants agree
//! on [`SoftwareDkgResult::chaincode_commitments`], or a relay could give two
//! of them different commitments and so different chaincodes.

use std::collections::BTreeMap;

use frost_secp256k1_tr::{
    keys::dkg::{part1, part2, part3, round1, round2},
    keys::{KeyPackage, PublicKeyPackage},
    Identifier,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::dealer::WalletChaincode;
use super::share::ShareMetadata;
use crate::error::{DkgFailure, FrostError, KeepError, Result};

/// Wire discriminator. Bumped when the serialized package layout changes so
/// old peers reject the newer packages loudly rather than mis-decoding.
pub const SOFTWARE_DKG_VERSION: u8 = 2;

const CHAINCODE_COMMIT_DOMAIN: &[u8] = b"keep-frost-dkg-chaincode-commit-v1";
const CHAINCODE_DOMAIN: &[u8] = b"keep-frost-dkg-chaincode-v1";

/// One participant's software DKG state machine. Same six-step public
/// interface `keep-cli` drives against the hardware signer, so the CLI
/// dispatches on the presence of `--hardware` without any protocol branching.
///
/// The state machine is linear and validates every transition, so an
/// out-of-order call (e.g. `dkg_round2` before every peer's round1 arrived)
/// returns a clear error rather than silently producing garbage.
pub struct SoftwareDkgSession {
    identifier: Identifier,
    max_signers: u16,
    min_signers: u16,
    our_index: u16,
    wallet_chaincode: WalletChaincode,
    state: DkgState,
}

/// One participant's random input to the group's wallet chaincode.
type Contribution = Zeroizing<[u8; 32]>;

enum DkgState {
    Init,
    AwaitingRound1 {
        secret: round1::SecretPackage,
        our_round1: round1::Package,
        peer_round1: BTreeMap<Identifier, round1::Package>,
        contribution: Option<Contribution>,
        commitments: BTreeMap<u16, [u8; 32]>,
    },
    AwaitingRound2 {
        secret: round2::SecretPackage,
        round1: BTreeMap<Identifier, round1::Package>,
        peer_round2: BTreeMap<Identifier, round2::Package>,
        contributions: BTreeMap<u16, Contribution>,
        commitments: BTreeMap<u16, [u8; 32]>,
    },
    Finalized,
}

/// Wire-format round1 package emitted by [`SoftwareDkgSession::round1`]. The
/// CLI encodes this as JSON and publishes it on the DKG topic; peers running
/// this same version decode it back via [`SoftwareDkgSession::round1_peer`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SoftwareRound1Wire {
    /// Discriminator so hardware peers reject the payload rather than
    /// silently mis-decoding. Must equal [`SOFTWARE_DKG_VERSION`].
    pub software_dkg_version: u8,
    /// The 1-indexed participant identifier that produced this package.
    pub sender_index: u16,
    /// Hex-encoded `frost_secp256k1_tr::keys::dkg::round1::Package::serialize`
    /// output.
    pub package_hex: String,
    /// Hex-encoded commitment to the sender's part of the wallet chaincode.
    /// Absent when the sender runs the DKG with [`WalletChaincode::Legacy`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chaincode_commitment_hex: Option<String>,
}

/// Wire-format round2 share, one per recipient. Encrypted per-recipient at
/// the CLI level (nip44) before publishing.
///
/// `package_hex` is a secret signing share, so `Debug` is redacted and must
/// stay that way: this struct crosses `#[tracing::instrument]` boundaries in
/// the CLI where a derived `Debug` would leak the share into logs.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct SoftwareRound2Wire {
    /// Discriminator, same rule as [`SoftwareRound1Wire`].
    pub software_dkg_version: u8,
    /// The 1-indexed participant identifier that produced this share.
    pub sender_index: u16,
    /// Hex-encoded `round2::Package` for the specific recipient. Secret.
    pub package_hex: String,
    /// Hex-encoded opening of the sender's round-1 chaincode commitment. Known
    /// to the group's participants only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chaincode_part_hex: Option<String>,
}

impl std::fmt::Debug for SoftwareRound2Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwareRound2Wire")
            .field("software_dkg_version", &self.software_dkg_version)
            .field("sender_index", &self.sender_index)
            .field("package_hex", &"<redacted>")
            .field("chaincode_part_hex", &"<redacted>")
            .finish()
    }
}

impl Drop for SoftwareRound2Wire {
    fn drop(&mut self) {
        // `package_hex` is a plaintext signing share. Scrub it on drop so the
        // hex string does not linger in freed heap; this covers both the wire
        // we produce in `round2()` and the one serde deserializes on receive.
        use zeroize::Zeroize;
        self.package_hex.zeroize();
        self.chaincode_part_hex.zeroize();
    }
}

/// Result returned from [`SoftwareDkgSession::finalize`], mirroring the
/// hardware finalize shape so the CLI can share printing / storage code.
pub struct SoftwareDkgResult {
    /// This participant's finalized KeyPackage. Store via
    /// `Keep::frost_store_dkg_share`.
    pub key_package: KeyPackage,
    /// The group's PublicKeyPackage. Also stored via the same helper so the
    /// verifying shares for every peer are available during aggregation.
    pub public_key_package: PublicKeyPackage,
    /// The BIP-340 x-only 32-byte group pubkey the shares reconstruct to.
    pub group_pubkey: [u8; 32],
    /// This participant's 1-indexed share number.
    pub our_index: u16,
    /// The chaincode of the group's wallet, the same for every participant.
    /// `None` for a group on the legacy chaincode.
    pub wallet_chaincode: Option<Zeroizing<[u8; 32]>>,
    /// Every participant's round-1 chaincode commitment by index, this one's
    /// included. Participants must confirm they hold the same set before using
    /// [`Self::wallet_chaincode`]. `None` for a group on the legacy chaincode.
    pub chaincode_commitments: Option<BTreeMap<u16, [u8; 32]>>,
}

impl SoftwareDkgResult {
    /// Metadata for storing this result as a share, with the group's wallet
    /// chaincode.
    pub fn share_metadata(&self, threshold: u16, total_shares: u16, name: String) -> ShareMetadata {
        let mut metadata = ShareMetadata::new(
            self.our_index,
            threshold,
            total_shares,
            self.group_pubkey,
            name,
        );
        metadata.wallet_chaincode = self.wallet_chaincode.as_deref().copied();
        metadata
    }
}

fn chaincode_commitment(index: u16, contribution: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CHAINCODE_COMMIT_DOMAIN)
        .chain_update(index.to_be_bytes())
        .chain_update(contribution)
        .finalize()
        .into()
}

fn combined_chaincode(
    group_pubkey: &[u8; 32],
    contributions: &BTreeMap<u16, Contribution>,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new()
        .chain_update(CHAINCODE_DOMAIN)
        .chain_update(group_pubkey)
        .chain_update((contributions.len() as u16).to_be_bytes());
    for (index, contribution) in contributions {
        hasher.update(index.to_be_bytes());
        hasher.update(contribution.as_slice());
    }
    Zeroizing::new(hasher.finalize().into())
}

fn decode_32(hex_str: &str, what: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hex_str, bytes.as_mut_slice())
        .map_err(|e| KeepError::Frost(format!("decode {what}: {e}")))?;
    Ok(bytes)
}

impl SoftwareDkgSession {
    /// Set up state for a `threshold`-of-`participants` DKG run where this
    /// process holds share `our_index` (1-indexed). Rejects thresholds
    /// outside `2..=participants` and indexes outside `1..=participants` so
    /// a caller cannot pass a validated config to `part1` and get an
    /// `UnknownIdentifier` late in the run.
    pub fn init(threshold: u16, participants: u16, our_index: u16) -> Result<Self> {
        if threshold < 2 || threshold > participants {
            return Err(KeepError::Frost(format!(
                "threshold must satisfy 2 <= t ({threshold}) <= n ({participants})"
            )));
        }
        if our_index < 1 || our_index > participants {
            return Err(KeepError::Frost(format!(
                "share index must satisfy 1..={participants}, got {our_index}"
            )));
        }
        let identifier = Identifier::try_from(our_index).map_err(|e| {
            KeepError::Frost(format!(
                "share index {our_index} is not a valid FROST identifier: {e}"
            ))
        })?;
        Ok(Self {
            identifier,
            max_signers: participants,
            min_signers: threshold,
            our_index,
            wallet_chaincode: WalletChaincode::default(),
            state: DkgState::Init,
        })
    }

    /// Choose the wallet chaincode of the group. Every participant must choose
    /// the same, or [`Self::check_round1_settings`] refuses the others.
    pub fn with_wallet_chaincode(mut self, wallet_chaincode: WalletChaincode) -> Self {
        self.wallet_chaincode = wallet_chaincode;
        self
    }

    /// Refuse a peer whose round-1 package shows a DKG this session cannot
    /// complete with: another wire version or another wallet chaincode choice.
    /// Nothing the peer sends later can fix either, so a caller that knows the
    /// package is really the peer's can end the run.
    pub fn check_round1_settings(
        &self,
        wire: &SoftwareRound1Wire,
    ) -> std::result::Result<(), DkgFailure> {
        let participant = wire.sender_index;
        if wire.software_dkg_version != SOFTWARE_DKG_VERSION {
            return Err(DkgFailure::VersionMismatch {
                participant,
                theirs: wire.software_dkg_version,
                ours: SOFTWARE_DKG_VERSION,
            });
        }
        match (
            self.wallet_chaincode,
            wire.chaincode_commitment_hex.is_some(),
        ) {
            (WalletChaincode::Random, true) | (WalletChaincode::Legacy, false) => Ok(()),
            (WalletChaincode::Random, false) => {
                Err(DkgFailure::PeerChoseLegacyChaincode { participant })
            }
            (WalletChaincode::Legacy, true) => {
                Err(DkgFailure::OnlyWeChoseLegacyChaincode { participant })
            }
        }
    }

    /// Run frost-core's `part1` and return the round1 wire package this
    /// participant broadcasts to every peer. Must be called before any
    /// `round1_peer` step and exactly once per session.
    pub fn round1(&mut self) -> Result<SoftwareRound1Wire> {
        if !matches!(self.state, DkgState::Init) {
            return Err(KeepError::Frost(
                "SoftwareDkgSession::round1 called out of order (already past round 1)".into(),
            ));
        }
        // The secret polynomial and the proof-of-knowledge nonce both come out
        // of this draw, and the polynomial's constant term is this
        // participant's contribution to the group key, so a degraded draw here
        // outlives every session rather than one of them.
        let (secret, package) = crate::frost::checked_draw(|rng| {
            #[expect(clippy::disallowed_methods)] // drawn through the checked source
            part1(self.identifier, self.max_signers, self.min_signers, rng)
        })?
        .map_err(|e| KeepError::Frost(format!("DKG part1 failed: {e}")))?;
        let package_bytes = package
            .serialize()
            .map_err(|e| KeepError::Frost(format!("serialize round1 package: {e}")))?;
        let contribution = self.wallet_chaincode.draw()?;
        let commitments: BTreeMap<u16, [u8; 32]> = contribution
            .iter()
            .map(|c| (self.our_index, chaincode_commitment(self.our_index, c)))
            .collect();
        let wire = SoftwareRound1Wire {
            software_dkg_version: SOFTWARE_DKG_VERSION,
            sender_index: self.our_index,
            package_hex: hex::encode(&package_bytes),
            chaincode_commitment_hex: commitments.get(&self.our_index).map(hex::encode),
        };
        self.state = DkgState::AwaitingRound1 {
            secret,
            our_round1: package,
            peer_round1: BTreeMap::new(),
            contribution,
            commitments,
        };
        Ok(wire)
    }

    /// Consume a peer's round1 wire package. Rejects a duplicate sender, a
    /// self-echo, and a version mismatch. Returns `true` if this call
    /// completed the round1 set (`peers = participants - 1`).
    pub fn round1_peer(&mut self, wire: &SoftwareRound1Wire) -> Result<bool> {
        self.check_round1_settings(wire)
            .map_err(|f| KeepError::FrostErr(FrostError::dkg_failed(f)))?;
        let (peer_round1, commitments) = match &mut self.state {
            DkgState::AwaitingRound1 {
                peer_round1,
                commitments,
                ..
            } => (peer_round1, commitments),
            _ => {
                return Err(KeepError::Frost(
                    "SoftwareDkgSession::round1_peer called out of order".into(),
                ));
            }
        };
        if wire.sender_index == self.our_index {
            return Err(KeepError::Frost(
                "peer round1 package echoes our own share index; refusing to self-mix".into(),
            ));
        }
        if wire.sender_index < 1 || wire.sender_index > self.max_signers {
            return Err(KeepError::Frost(format!(
                "peer round1 sender_index {} out of range [1, {}]",
                wire.sender_index, self.max_signers,
            )));
        }
        let peer_id = Identifier::try_from(wire.sender_index).map_err(|e| {
            KeepError::Frost(format!(
                "peer index {} is not a valid FROST identifier: {e}",
                wire.sender_index
            ))
        })?;
        if peer_round1.contains_key(&peer_id) {
            return Err(KeepError::Frost(format!(
                "duplicate round1 package from peer {}",
                wire.sender_index
            )));
        }
        let bytes = hex::decode(&wire.package_hex)
            .map_err(|e| KeepError::Frost(format!("decode round1 package hex: {e}")))?;
        let package = round1::Package::deserialize(&bytes)
            .map_err(|e| KeepError::Frost(format!("deserialize round1 package: {e}")))?;
        if let Some(commitment) = &wire.chaincode_commitment_hex {
            let commitment = decode_32(commitment, "chaincode commitment")?;
            commitments.insert(wire.sender_index, *commitment);
        }
        peer_round1.insert(peer_id, package);
        Ok(peer_round1.len() as u16 + 1 == self.max_signers)
    }

    /// Run frost-core's `part2` and return the per-recipient round2 wire
    /// packages. Refuses to run until every peer's round1 package has
    /// landed.
    pub fn round2(&mut self) -> Result<Vec<(u16, SoftwareRound2Wire)>> {
        let (secret, our_round1, peer_round1, contribution, commitments) =
            match std::mem::replace(&mut self.state, DkgState::Finalized) {
                DkgState::AwaitingRound1 {
                    secret,
                    our_round1,
                    peer_round1,
                    contribution,
                    commitments,
                } if (peer_round1.len() as u16) + 1 == self.max_signers => {
                    (secret, our_round1, peer_round1, contribution, commitments)
                }
                other => {
                    // Restore the pre-call state on an out-of-order call so the
                    // caller keeps its round1 collection. This recovery only
                    // covers the guard-mismatch arm; once the guard passes below,
                    // the state has already advanced to `Finalized`.
                    self.state = other;
                    return Err(KeepError::Frost(
                        "SoftwareDkgSession::round2 called before every peer's round1 arrived"
                            .into(),
                    ));
                }
            };
        // Past this point the state is already `Finalized`: a `part2` failure is
        // a terminal protocol error, so the session is intentionally not rewound.
        let (round2_secret, round2_packages) =
            part2(secret, &peer_round1).map_err(|e| KeepError::Frost(format!("DKG part2: {e}")))?;

        let mut wires: Vec<(u16, SoftwareRound2Wire)> = Vec::new();
        for (peer_id, package) in &round2_packages {
            let recipient_index = identifier_to_u16(peer_id).ok_or_else(|| {
                KeepError::Frost("DKG part2 returned package for unknown identifier".into())
            })?;
            // `bytes` is a plaintext signing share; keep it in a scrubbed
            // buffer so it does not linger in freed heap after this loop.
            let bytes = Zeroizing::new(
                package
                    .serialize()
                    .map_err(|e| KeepError::Frost(format!("serialize round2 package: {e}")))?,
            );
            wires.push((
                recipient_index,
                SoftwareRound2Wire {
                    software_dkg_version: SOFTWARE_DKG_VERSION,
                    sender_index: self.our_index,
                    package_hex: hex::encode(&bytes),
                    chaincode_part_hex: contribution.as_ref().map(|c| hex::encode(c.as_slice())),
                },
            ));
        }

        // Rebuild the full round1 map with our own entry, which `part3` needs.
        let mut round1_all = peer_round1;
        round1_all.insert(self.identifier, our_round1);

        self.state = DkgState::AwaitingRound2 {
            secret: round2_secret,
            round1: round1_all,
            peer_round2: BTreeMap::new(),
            contributions: contribution
                .map(|c| (self.our_index, c))
                .into_iter()
                .collect(),
            commitments,
        };
        Ok(wires)
    }

    /// Consume a peer's round2 share targeted at us. Same version + range +
    /// duplicate checks as `round1_peer`. Returns `true` if this call
    /// completed the round2 set.
    pub fn receive_share(&mut self, wire: &SoftwareRound2Wire) -> Result<bool> {
        let (peer_round2, contributions, commitments) = match &mut self.state {
            DkgState::AwaitingRound2 {
                peer_round2,
                contributions,
                commitments,
                ..
            } => (peer_round2, contributions, &*commitments),
            _ => {
                return Err(KeepError::Frost(
                    "SoftwareDkgSession::receive_share called out of order".into(),
                ));
            }
        };
        if wire.software_dkg_version != SOFTWARE_DKG_VERSION {
            return Err(KeepError::Frost(format!(
                "peer round2 share uses unsupported software_dkg_version {}, expected {}",
                wire.software_dkg_version, SOFTWARE_DKG_VERSION,
            )));
        }
        if wire.sender_index == self.our_index {
            return Err(KeepError::Frost(
                "peer round2 share echoes our own share index; refusing to self-mix".into(),
            ));
        }
        if wire.sender_index < 1 || wire.sender_index > self.max_signers {
            return Err(KeepError::Frost(format!(
                "peer round2 sender_index {} out of range [1, {}]",
                wire.sender_index, self.max_signers,
            )));
        }
        let peer_id = Identifier::try_from(wire.sender_index).map_err(|e| {
            KeepError::Frost(format!(
                "peer index {} is not a valid FROST identifier: {e}",
                wire.sender_index
            ))
        })?;
        if peer_round2.contains_key(&peer_id) {
            return Err(KeepError::Frost(format!(
                "duplicate round2 share from peer {}",
                wire.sender_index
            )));
        }
        let bytes = Zeroizing::new(
            hex::decode(&wire.package_hex)
                .map_err(|e| KeepError::Frost(format!("decode round2 share hex: {e}")))?,
        );
        let package = round2::Package::deserialize(&bytes)
            .map_err(|e| KeepError::Frost(format!("deserialize round2 share: {e}")))?;
        let part = match (
            commitments.get(&wire.sender_index),
            &wire.chaincode_part_hex,
        ) {
            (Some(commitment), Some(part)) => {
                let part = decode_32(part, "chaincode part")?;
                if chaincode_commitment(wire.sender_index, &part) != *commitment {
                    return Err(KeepError::Frost(format!(
                        "peer {} revealed a chaincode part that does not open its round 1 \
                         commitment",
                        wire.sender_index
                    )));
                }
                Some(part)
            }
            (None, None) => None,
            _ => {
                return Err(KeepError::Frost(format!(
                    "peer {} sent a chaincode part in one round but not the other",
                    wire.sender_index
                )))
            }
        };
        if let Some(part) = part {
            contributions.insert(wire.sender_index, part);
        }
        peer_round2.insert(peer_id, package);
        Ok(peer_round2.len() as u16 + 1 == self.max_signers)
    }

    /// Finalize the DKG. Refuses to run until every peer's round2 share has
    /// arrived. On success the session state is consumed; further method
    /// calls return an error.
    pub fn finalize(&mut self) -> Result<SoftwareDkgResult> {
        let (secret, round1, round2, contributions, commitments) =
            match std::mem::replace(&mut self.state, DkgState::Finalized) {
                DkgState::AwaitingRound2 {
                    secret,
                    round1,
                    peer_round2,
                    contributions,
                    commitments,
                } if (peer_round2.len() as u16) + 1 == self.max_signers => {
                    (secret, round1, peer_round2, contributions, commitments)
                }
                other => {
                    self.state = other;
                    return Err(KeepError::Frost(
                        "SoftwareDkgSession::finalize called before every peer's round2 arrived"
                            .into(),
                    ));
                }
            };

        // part3 wants round1 packages from peers only (not our own), so strip
        // our identifier out before handing the map in.
        let mut round1_peers = round1;
        round1_peers.remove(&self.identifier);

        let (key_package, public_key_package) = part3(&secret, &round1_peers, &round2)
            .map_err(|e| KeepError::Frost(format!("DKG part3: {e}")))?;

        // Single source of truth for x-only group pubkey extraction, shared with
        // the trusted-dealer path so both handle the 32- and 33-byte encodings.
        let group_pubkey = super::dealer::extract_group_pubkey(&public_key_package)?;

        let (wallet_chaincode, chaincode_commitments) = match self.wallet_chaincode {
            WalletChaincode::Legacy => (None, None),
            WalletChaincode::Random => {
                if contributions.len() != self.max_signers as usize {
                    return Err(KeepError::Frost(
                        "DKG is missing a participant's chaincode part".into(),
                    ));
                }
                (
                    Some(combined_chaincode(&group_pubkey, &contributions)),
                    Some(commitments),
                )
            }
        };

        Ok(SoftwareDkgResult {
            key_package,
            public_key_package,
            group_pubkey,
            our_index: self.our_index,
            wallet_chaincode,
            chaincode_commitments,
        })
    }

    /// This participant's 1-indexed share number.
    pub fn our_index(&self) -> u16 {
        self.our_index
    }
}

fn identifier_to_u16(id: &Identifier) -> Option<u16> {
    // frost-core's `Identifier` serialize is a big-endian 32-byte scalar
    // where the value we care about lives in the last two bytes for
    // participant indexes 1..=u16::MAX.
    let bytes = id.serialize();
    if bytes.len() < 32 {
        return None;
    }
    for &b in &bytes[..30] {
        if b != 0 {
            return None;
        }
    }
    Some(u16::from_be_bytes([bytes[30], bytes[31]]))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::frost::signing::sign_with_local_shares;
    use crate::frost::SharePackage;

    /// Run a full 2-of-3 software DKG and verify the resulting shares can
    /// aggregate a valid signature under the derived group pubkey.
    #[test]
    fn end_to_end_2_of_3_software_dkg() {
        run_group(2, 3);
    }

    /// A larger 3-of-5 group, exercising deeper participant sets and
    /// verifying the aggregated signature still verifies under the derived
    /// group pubkey.
    #[test]
    fn end_to_end_3_of_5_software_dkg() {
        run_group(3, 5);
    }

    fn run_group(threshold: u16, participants: u16) {
        let share_packages = software_dkg_shares(threshold, participants);
        let message = b"software dkg produces spendable shares";
        let sig = sign_with_local_shares(&share_packages[..threshold as usize], message).unwrap();
        assert_eq!(sig.len(), 64);
    }

    /// Every participant's `SharePackage` from a full in-memory software DKG.
    pub(crate) fn software_dkg_shares(threshold: u16, participants: u16) -> Vec<SharePackage> {
        software_dkg_results(threshold, participants, WalletChaincode::Random)
            .iter()
            .map(|r| {
                let metadata = r.share_metadata(threshold, participants, "dkg-test".into());
                SharePackage::new(metadata, &r.key_package, &r.public_key_package).unwrap()
            })
            .collect()
    }

    fn software_dkg_results(
        threshold: u16,
        participants: u16,
        wallet_chaincode: WalletChaincode,
    ) -> Vec<SoftwareDkgResult> {
        let mut sessions: Vec<SoftwareDkgSession> = (1..=participants)
            .map(|idx| {
                SoftwareDkgSession::init(threshold, participants, idx)
                    .unwrap()
                    .with_wallet_chaincode(wallet_chaincode)
            })
            .collect();

        // Round 1: every session emits a wire package.
        let round1_wires: Vec<SoftwareRound1Wire> =
            sessions.iter_mut().map(|s| s.round1().unwrap()).collect();

        // Every session ingests every OTHER session's round1 wire.
        for (i, session) in sessions.iter_mut().enumerate() {
            for (j, wire) in round1_wires.iter().enumerate() {
                if i == j {
                    continue;
                }
                session.round1_peer(wire).unwrap();
            }
        }

        // Round 2: each session emits per-recipient wires.
        let mut per_session_round2: Vec<Vec<(u16, SoftwareRound2Wire)>> =
            sessions.iter_mut().map(|s| s.round2().unwrap()).collect();

        // Deliver each round2 share to its intended recipient.
        for (sender_i, wires) in per_session_round2.drain(..).enumerate() {
            for (recipient_index, wire) in wires {
                let recipient_i = (recipient_index - 1) as usize;
                assert_ne!(recipient_i, sender_i, "no self-shares in round 2");
                sessions[recipient_i].receive_share(&wire).unwrap();
            }
        }

        // Finalize every session and check group_pubkey agreement.
        let results: Vec<SoftwareDkgResult> =
            sessions.iter_mut().map(|s| s.finalize().unwrap()).collect();
        let first_group = results[0].group_pubkey;
        for r in &results {
            assert_eq!(r.group_pubkey, first_group);
        }

        results
    }

    /// Every participant ends with the same chaincode, which is not the one
    /// anyone can derive from the group's public key, and each group draws its
    /// own.
    #[test]
    fn every_participant_gets_the_same_random_wallet_chaincode() {
        for (threshold, participants) in [(2, 2), (2, 3), (3, 5)] {
            let results = software_dkg_results(threshold, participants, WalletChaincode::Random);
            let chaincode = results[0].wallet_chaincode.clone().unwrap();
            assert_ne!(
                *chaincode,
                crate::frost_bip32::legacy_chaincode(&results[0].group_pubkey)
            );
            let commitments = results[0].chaincode_commitments.clone().unwrap();
            assert_eq!(commitments.len(), participants as usize);
            for r in &results {
                assert_eq!(r.wallet_chaincode.as_ref(), Some(&chaincode));
                assert_eq!(r.chaincode_commitments.as_ref(), Some(&commitments));
                assert_eq!(
                    r.share_metadata(threshold, participants, "g".into())
                        .wallet_chaincode,
                    Some(*chaincode)
                );
            }
            let other = software_dkg_results(threshold, participants, WalletChaincode::Random);
            assert_ne!(other[0].wallet_chaincode.as_ref(), Some(&chaincode));
        }
    }

    #[test]
    fn a_legacy_dkg_group_carries_no_chaincode() {
        for r in software_dkg_results(2, 3, WalletChaincode::Legacy) {
            assert!(r.wallet_chaincode.is_none());
            assert!(r.chaincode_commitments.is_none());
            assert_eq!(r.share_metadata(2, 3, "g".into()).wallet_chaincode, None);
        }
    }

    /// The combined chaincode and the commitment pin their exact bytes, since
    /// every participant must compute the same.
    #[test]
    fn chaincode_hashes_match_their_reference() {
        let parts: BTreeMap<u16, Contribution> = [
            (1, Zeroizing::new([0x11; 32])),
            (2, Zeroizing::new([0x22; 32])),
        ]
        .into();
        let mut preimage = b"keep-frost-dkg-chaincode-v1".to_vec();
        preimage.extend([9u8; 32]);
        preimage.extend([0, 2, 0, 1]);
        preimage.extend([0x11; 32]);
        preimage.extend([0, 2]);
        preimage.extend([0x22; 32]);
        assert_eq!(
            combined_chaincode(&[9; 32], &parts).as_slice(),
            Sha256::digest(&preimage).as_slice()
        );

        let mut preimage = b"keep-frost-dkg-chaincode-commit-v1".to_vec();
        preimage.extend([0, 2]);
        preimage.extend([0x22; 32]);
        assert_eq!(
            chaincode_commitment(2, &[0x22; 32]).as_slice(),
            Sha256::digest(&preimage).as_slice()
        );
    }

    /// Participants that disagree on the wallet chaincode refuse each other in
    /// both directions, so one cannot move the others to the public chain.
    #[test]
    fn participants_that_disagree_on_the_chaincode_refuse_each_other() {
        let mut random = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let mut legacy = SoftwareDkgSession::init(2, 2, 2)
            .unwrap()
            .with_wallet_chaincode(WalletChaincode::Legacy);
        let from_random = random.round1().unwrap();
        let from_legacy = legacy.round1().unwrap();
        assert_eq!(
            failure(random.round1_peer(&from_legacy)),
            DkgFailure::PeerChoseLegacyChaincode { participant: 2 }
        );
        assert_eq!(
            failure(legacy.round1_peer(&from_random)),
            DkgFailure::OnlyWeChoseLegacyChaincode { participant: 1 }
        );
        assert!(random.round2().is_err());
        assert!(legacy.round2().is_err());
    }

    /// A round-1 package from before the wallet chaincode still parses, so the
    /// refusal can name the version instead of ignoring the peer.
    #[test]
    fn a_version_1_round1_package_is_refused_by_version() {
        let mut a = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let _ = a.round1().unwrap();
        let old: SoftwareRound1Wire = serde_json::from_str(
            r#"{"software_dkg_version":1,"sender_index":2,"package_hex":"00"}"#,
        )
        .unwrap();
        assert_eq!(
            failure(a.round1_peer(&old)),
            DkgFailure::VersionMismatch {
                participant: 2,
                theirs: 1,
                ours: SOFTWARE_DKG_VERSION
            }
        );
    }

    /// A revealed part must open the sender's own commitment. A refused share
    /// leaves the slot free for the honest one.
    #[test]
    fn a_chaincode_part_that_does_not_open_its_commitment_is_refused() {
        let (mut a, _b, a2, b2) = advanced_2of2();
        let honest = &b2[0].1;

        let mut changed = honest.clone();
        changed.chaincode_part_hex = Some(hex::encode([7u8; 32]));
        assert_frost_reason(
            a.receive_share(&changed).unwrap_err(),
            "does not open its round 1 commitment",
        );

        let mut copied = honest.clone();
        copied.chaincode_part_hex = a2[0].1.chaincode_part_hex.clone();
        assert_frost_reason(
            a.receive_share(&copied).unwrap_err(),
            "does not open its round 1 commitment",
        );

        let mut missing = honest.clone();
        missing.chaincode_part_hex = None;
        assert_frost_reason(
            a.receive_share(&missing).unwrap_err(),
            "in one round but not the other",
        );

        let mut short = honest.clone();
        short.chaincode_part_hex = Some("aa".into());
        assert_frost_reason(
            a.receive_share(&short).unwrap_err(),
            "decode chaincode part",
        );

        assert!(a.receive_share(honest).unwrap());
        assert!(a.finalize().is_ok());
    }

    #[test]
    fn a_malformed_chaincode_commitment_is_refused_and_can_be_resent() {
        let mut a = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let mut b = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let _ = a.round1().unwrap();
        let honest = b.round1().unwrap();
        let mut bad = honest.clone();
        bad.chaincode_commitment_hex = Some("zz".into());
        assert_frost_reason(
            a.round1_peer(&bad).unwrap_err(),
            "decode chaincode commitment",
        );
        assert!(a.round1_peer(&honest).unwrap());
    }

    #[test]
    fn round2_debug_hides_the_share_and_the_chaincode_part() {
        let (_a, _b, a2, _b2) = advanced_2of2();
        let wire = &a2[0].1;
        let shown = format!("{wire:?}");
        assert!(!shown.contains(&wire.package_hex));
        assert!(!shown.contains(wire.chaincode_part_hex.as_ref().unwrap()));
    }

    /// A version-tag mismatch on a peer's round1 package MUST refuse rather
    /// than silently mis-decoding a future / stranger wire format.
    #[test]
    fn round1_peer_refuses_bad_version() {
        let mut a = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let mut b = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let _ = a.round1().unwrap();
        let mut b_wire = b.round1().unwrap();
        b_wire.software_dkg_version = 99;
        assert_eq!(
            failure(a.round1_peer(&b_wire)),
            DkgFailure::VersionMismatch {
                participant: 2,
                theirs: 99,
                ours: SOFTWARE_DKG_VERSION
            }
        );
    }

    /// A peer sending two round1 packages is refused; otherwise a hostile
    /// peer could bias the resulting key with a late substitution.
    #[test]
    fn duplicate_round1_package_from_peer_refused() {
        let mut a = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let mut b = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let _ = a.round1().unwrap();
        let b_wire = b.round1().unwrap();
        a.round1_peer(&b_wire).unwrap();
        let err = a
            .round1_peer(&b_wire)
            .expect_err("duplicate round1 must be refused");
        assert!(matches!(err, KeepError::Frost(_)));
    }

    /// Calling `round2` before every peer's round1 lands must refuse without
    /// destroying the state we already have.
    #[test]
    fn round2_before_full_round1_refuses() {
        let mut s = SoftwareDkgSession::init(2, 3, 1).unwrap();
        let _ = s.round1().unwrap();
        let err = s
            .round2()
            .expect_err("incomplete round1 -> round2 must be refused");
        assert!(matches!(err, KeepError::Frost(_)));
    }

    /// Invalid config (threshold above participants, threshold below 2, or
    /// out-of-range index) fails at init.
    #[test]
    fn init_rejects_bad_config() {
        assert!(SoftwareDkgSession::init(1, 3, 1).is_err());
        assert!(SoftwareDkgSession::init(4, 3, 1).is_err());
        assert!(SoftwareDkgSession::init(2, 3, 0).is_err());
        assert!(SoftwareDkgSession::init(2, 3, 4).is_err());
    }

    /// An n-of-n group (threshold == participants) completes DKG and its full
    /// set of shares aggregates a valid signature.
    #[test]
    fn end_to_end_3_of_3_software_dkg() {
        run_group(3, 3);
    }

    fn failure<T>(result: Result<T>) -> DkgFailure {
        match result {
            Err(KeepError::FrostErr(FrostError::DkgFailed { failure, .. })) => failure,
            Err(other) => panic!("expected a DkgFailure, got {other:?}"),
            Ok(_) => panic!("expected a DkgFailure"),
        }
    }

    type Round2Wires = Vec<(u16, SoftwareRound2Wire)>;

    /// Assert `err` is a `KeepError::Frost` whose message names the specific
    /// guard, so a negative test cannot pass on a different Frost error (bad
    /// hex, deserialize failure, wrong state) than the one it means to pin.
    fn assert_frost_reason(err: KeepError, needle: &str) {
        match err {
            KeepError::Frost(msg) => assert!(
                msg.contains(needle),
                "expected Frost error containing {needle:?}, got: {msg}"
            ),
            other => panic!("expected KeepError::Frost, got {other:?}"),
        }
    }

    /// Two 2-of-2 sessions advanced through the round1 exchange and round2
    /// emission, each in `AwaitingRound2` and holding the other's round2 wires.
    /// `a`'s wires carry `sender_index == 1`, `b`'s carry `sender_index == 2`.
    fn advanced_2of2() -> (
        SoftwareDkgSession,
        SoftwareDkgSession,
        Round2Wires,
        Round2Wires,
    ) {
        let mut a = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let mut b = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let aw = a.round1().unwrap();
        let bw = b.round1().unwrap();
        a.round1_peer(&bw).unwrap();
        b.round1_peer(&aw).unwrap();
        let a2 = a.round2().unwrap();
        let b2 = b.round2().unwrap();
        (a, b, a2, b2)
    }

    /// Peer drop mid-round-2: a participant that never receives one peer's
    /// round2 share must refuse to finalize rather than derive a key from an
    /// incomplete set.
    #[test]
    fn finalize_refuses_when_a_peer_round2_share_is_missing() {
        let mut sessions: Vec<SoftwareDkgSession> = (1..=3)
            .map(|idx| SoftwareDkgSession::init(2, 3, idx).unwrap())
            .collect();
        let round1_wires: Vec<SoftwareRound1Wire> =
            sessions.iter_mut().map(|s| s.round1().unwrap()).collect();
        for (i, session) in sessions.iter_mut().enumerate() {
            for (j, wire) in round1_wires.iter().enumerate() {
                if i != j {
                    session.round1_peer(wire).unwrap();
                }
            }
        }
        let per_session_round2: Vec<Vec<(u16, SoftwareRound2Wire)>> =
            sessions.iter_mut().map(|s| s.round2().unwrap()).collect();

        // Deliver to participant 1 only participant 2's share; participant 3's
        // share is intentionally dropped.
        for (recipient_index, wire) in &per_session_round2[1] {
            if *recipient_index == 1 {
                sessions[0].receive_share(wire).unwrap();
            }
        }

        // `SoftwareDkgResult` holds key material and is intentionally not
        // `Debug`, so match on the error directly rather than `expect_err`.
        // Pin the pre-`part3` completeness guard by name: without the message
        // check a deleted guard would still be masked by part3's own failure
        // on the incomplete set.
        match sessions[0].finalize() {
            Err(err) => assert_frost_reason(err, "before every peer's round2 arrived"),
            Ok(_) => panic!("a missing peer round2 share must refuse finalize"),
        }
    }

    /// A peer sending two round2 shares is refused; a late substitution could
    /// otherwise bias the recipient's key material.
    #[test]
    fn duplicate_round2_share_refused() {
        let (mut a, _b, _a2, b2) = advanced_2of2();
        // b2 carries b's share destined for recipient 1 (a).
        let (recipient, wire) = &b2[0];
        assert_eq!(*recipient, 1);
        a.receive_share(wire).unwrap();
        let err = a
            .receive_share(wire)
            .expect_err("duplicate round2 share must be refused");
        assert_frost_reason(err, "duplicate round2 share from peer");
    }

    /// A round2 share whose `sender_index` equals our own is refused, so a
    /// participant cannot be tricked into mixing its own share back in.
    #[test]
    fn round2_share_echoing_our_index_refused() {
        let (mut a, _b, a2, _b2) = advanced_2of2();
        // a2 is a's own share (sender_index == 1) destined for recipient 2.
        let (_recipient, own_wire) = &a2[0];
        assert_eq!(own_wire.sender_index, 1);
        let err = a
            .receive_share(own_wire)
            .expect_err("a self-echoed round2 share must be refused");
        assert_frost_reason(err, "echoes our own share index");
    }

    /// `receive_share` before `round2` (wrong state) is refused without
    /// corrupting session state.
    #[test]
    fn receive_share_out_of_order_refused() {
        let (_a, _b, _a2, b2) = advanced_2of2();
        let (_recipient, wire) = &b2[0];
        // A fresh session is still in the initial state, not AwaitingRound2.
        let mut fresh = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let err = fresh
            .receive_share(wire)
            .expect_err("receive_share before round2 must be refused");
        assert_frost_reason(err, "receive_share called out of order");
    }

    #[test]
    fn identifier_round_trip() {
        for idx in [1u16, 2, 5, 42, 255, 300, 1000, 65535] {
            let id = Identifier::try_from(idx).unwrap();
            assert_eq!(identifier_to_u16(&id), Some(idx));
        }
    }
}
