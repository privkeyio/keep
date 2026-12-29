// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Trusted dealer key generation for FROST.
use frost::keys::{IdentifierList, KeyPackage, PublicKeyPackage};
use frost_secp256k1_tr as frost;
use zeroize::Zeroizing;

use crate::error::{KeepError, Result};

use super::share::{ShareMetadata, SharePackage};

/// Configuration for a threshold signature scheme.
#[derive(Clone, Copy)]
pub struct ThresholdConfig {
    /// Minimum number of shares required to sign.
    pub threshold: u16,
    /// Total number of shares to generate.
    pub total_shares: u16,
}

impl ThresholdConfig {
    /// Create a new threshold configuration.
    ///
    /// Requires: threshold >= 2, total_shares >= threshold, total_shares <= 255.
    pub fn new(threshold: u16, total_shares: u16) -> Result<Self> {
        if threshold < 2 {
            return Err(KeepError::Frost("Threshold must be at least 2".into()));
        }
        if total_shares < threshold {
            return Err(KeepError::Frost("Total shares must be >= threshold".into()));
        }
        if total_shares > 255 {
            return Err(KeepError::Frost("Maximum 255 shares supported".into()));
        }

        Ok(Self {
            threshold,
            total_shares,
        })
    }

    /// Create a 2-of-3 threshold configuration.
    pub fn two_of_three() -> Self {
        Self {
            threshold: 2,
            total_shares: 3,
        }
    }

    /// Create a 3-of-5 threshold configuration.
    pub fn three_of_five() -> Self {
        Self {
            threshold: 3,
            total_shares: 5,
        }
    }
}

/// The BIP-32 chaincode a new group's wallet derives its addresses under.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WalletChaincode {
    /// A chaincode drawn at random and stored with every share, so the
    /// group's public key alone does not reveal its wallet.
    #[default]
    Random,
    /// The chaincode derived from the group's public key
    /// ([`crate::frost_bip32::legacy_chaincode`]). Anyone who knows the group's
    /// public key can derive every address of its wallet.
    Legacy,
}

impl WalletChaincode {
    pub(super) fn draw(self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        match self {
            Self::Random => Ok(Some(Zeroizing::new(crate::crypto::try_random_bytes()?))),
            Self::Legacy => Ok(None),
        }
    }
}

/// **WARNING: Testing/development only. Do not use in production.**
///
/// The trusted dealer approach generates the full private key on a single machine during
/// key generation, which creates a single point of compromise. If that machine is breached
/// during generation, all funds are at risk.
///
/// For production use, use distributed key generation (`keep frost network dkg`) where each
/// participant contributes entropy independently and the full private key is never computed
/// or exists on any single device.
pub struct TrustedDealer {
    config: ThresholdConfig,
    wallet_chaincode: WalletChaincode,
}

impl TrustedDealer {
    /// Create a new trusted dealer whose groups get a random wallet chaincode.
    pub fn new(config: ThresholdConfig) -> Self {
        Self {
            config,
            wallet_chaincode: WalletChaincode::default(),
        }
    }

    /// Choose the wallet chaincode of the groups this dealer creates.
    pub fn with_wallet_chaincode(mut self, wallet_chaincode: WalletChaincode) -> Self {
        self.wallet_chaincode = wallet_chaincode;
        self
    }

    /// Generate a new threshold key and split into shares.
    ///
    /// Returns (share packages, public key package).
    pub fn generate(&self, name: &str) -> Result<(Vec<SharePackage>, PublicKeyPackage)> {
        // This draw is the group key. Nothing later can recover from it being
        // predictable, so it is the one draw in the crate most worth checking.
        let (shares, pubkey_pkg) = crate::frost::checked_draw(|rng| {
            #[expect(clippy::disallowed_methods)] // drawn through the checked source
            frost::keys::generate_with_dealer(
                self.config.total_shares,
                self.config.threshold,
                IdentifierList::Default,
                rng,
            )
        })?
        .map_err(|e| KeepError::Frost(format!("Key generation failed: {e}")))?;

        let group_pubkey = extract_group_pubkey(&pubkey_pkg)?;
        let chaincode = self.wallet_chaincode.draw()?;

        let packages: Result<Vec<SharePackage>> = shares
            .into_iter()
            .enumerate()
            .map(|(idx, (_, secret_share))| {
                let key_package = KeyPackage::try_from(secret_share)
                    .map_err(|e| KeepError::Frost(format!("KeyPackage conversion failed: {e}")))?;

                let identifier = (idx + 1) as u16;

                let mut metadata = ShareMetadata::new(
                    identifier,
                    self.config.threshold,
                    self.config.total_shares,
                    group_pubkey,
                    name.to_string(),
                );
                metadata.wallet_chaincode = chaincode.as_deref().copied();

                SharePackage::new(metadata, &key_package, &pubkey_pkg)
            })
            .collect();

        Ok((packages?, pubkey_pkg))
    }

    /// Split an existing secret key into threshold shares.
    pub fn split_existing(
        &self,
        secret: &[u8; 32],
        name: &str,
    ) -> Result<(Vec<SharePackage>, PublicKeyPackage)> {
        let signing_key = frost::SigningKey::deserialize(secret)
            .map_err(|e| KeepError::Frost(format!("Invalid signing key: {e}")))?;

        // The key is the caller's here, but the polynomial that splits it is
        // drawn, and a predictable polynomial gives away the other shares.
        let (shares, pubkey_pkg) = crate::frost::checked_draw(|rng| {
            #[expect(clippy::disallowed_methods)] // drawn through the checked source
            frost::keys::split(
                &signing_key,
                self.config.total_shares,
                self.config.threshold,
                IdentifierList::Default,
                rng,
            )
        })?
        .map_err(|e| KeepError::Frost(format!("Key split failed: {e}")))?;

        let group_pubkey = extract_group_pubkey(&pubkey_pkg)?;
        let chaincode = self.wallet_chaincode.draw()?;

        let packages: Result<Vec<SharePackage>> = shares
            .into_iter()
            .enumerate()
            .map(|(idx, (_, secret_share))| {
                let key_package = KeyPackage::try_from(secret_share)
                    .map_err(|e| KeepError::Frost(format!("KeyPackage conversion failed: {e}")))?;

                let identifier = (idx + 1) as u16;

                let mut metadata = ShareMetadata::new(
                    identifier,
                    self.config.threshold,
                    self.config.total_shares,
                    group_pubkey,
                    name.to_string(),
                );
                metadata.wallet_chaincode = chaincode.as_deref().copied();

                SharePackage::new(metadata, &key_package, &pubkey_pkg)
            })
            .collect();

        Ok((packages?, pubkey_pkg))
    }
}

pub(super) fn extract_group_pubkey(pubkey_pkg: &PublicKeyPackage) -> Result<[u8; 32]> {
    let verifying_key = pubkey_pkg.verifying_key();
    let serialized = verifying_key
        .serialize()
        .map_err(|e| KeepError::Frost(format!("Failed to serialize verifying key: {e}")))?;
    let bytes = serialized.as_slice();

    let mut pubkey = [0u8; 32];
    if bytes.len() == 33 {
        pubkey.copy_from_slice(&bytes[1..33]);
    } else if bytes.len() == 32 {
        pubkey.copy_from_slice(&bytes[0..32]);
    } else {
        return Err(KeepError::Frost(format!(
            "Invalid group pubkey length: expected 32 or 33, got {}",
            bytes.len()
        )));
    }
    Ok(pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_two_of_three() {
        let config = ThresholdConfig::two_of_three();
        let dealer = TrustedDealer::new(config);
        let (shares, pubkey_pkg) = dealer.generate("test").unwrap();

        assert_eq!(shares.len(), 3);
        for share in &shares {
            assert_eq!(share.metadata.threshold, 2);
            assert_eq!(share.metadata.total_shares, 3);
            assert_eq!(share.group_pubkey(), shares[0].group_pubkey());
        }

        let vk = pubkey_pkg.verifying_key();
        let vk_bytes = vk.serialize().unwrap();
        assert_eq!(vk_bytes.as_slice().len(), 33);
    }

    #[test]
    fn test_split_preserves_pubkey() {
        use crate::crypto::random_bytes;

        let secret: [u8; 32] = random_bytes();
        let config = ThresholdConfig::two_of_three();
        let dealer = TrustedDealer::new(config);

        let (shares, pubkey_pkg) = dealer.split_existing(&secret, "split").unwrap();

        let expected_pubkey = pubkey_pkg.verifying_key().serialize().unwrap();
        let expected_slice = expected_pubkey.as_slice();
        assert_eq!(expected_slice.len(), 33);

        let mut expected_bytes = [0u8; 32];
        expected_bytes.copy_from_slice(&expected_slice[1..33]);

        assert_eq!(shares[0].group_pubkey(), &expected_bytes);
    }

    #[test]
    fn every_share_of_a_group_gets_the_same_random_chaincode() {
        let dealer = TrustedDealer::new(ThresholdConfig::two_of_three());
        let secret: [u8; 32] = crate::crypto::random_bytes();
        let groups = [
            dealer.generate("a").unwrap().0,
            dealer.generate("b").unwrap().0,
            dealer.split_existing(&secret, "c").unwrap().0,
        ];
        let chaincodes: Vec<[u8; 32]> = groups
            .iter()
            .map(|shares| {
                let chaincode = shares[0].metadata.wallet_chaincode.unwrap();
                assert_ne!(
                    chaincode,
                    crate::frost_bip32::legacy_chaincode(shares[0].group_pubkey())
                );
                for share in shares {
                    assert_eq!(share.metadata.wallet_chaincode, Some(chaincode));
                }
                chaincode
            })
            .collect();
        assert_ne!(chaincodes[0], chaincodes[1]);
        assert_ne!(chaincodes[0], chaincodes[2]);
        assert_ne!(chaincodes[1], chaincodes[2]);
    }

    #[test]
    fn the_legacy_option_stores_no_chaincode() {
        let dealer = TrustedDealer::new(ThresholdConfig::two_of_three())
            .with_wallet_chaincode(WalletChaincode::Legacy);
        let secret: [u8; 32] = crate::crypto::random_bytes();
        let generated = dealer.generate("a").unwrap().0;
        let split = dealer.split_existing(&secret, "b").unwrap().0;
        for share in generated.iter().chain(&split) {
            assert_eq!(share.metadata.wallet_chaincode, None);
        }
    }

    #[test]
    fn test_invalid_config() {
        assert!(ThresholdConfig::new(1, 3).is_err());
        assert!(ThresholdConfig::new(3, 2).is_err());
        assert!(ThresholdConfig::new(2, 256).is_err());
    }
}
