// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::str::FromStr;

use bitcoin::bip32::{ChainCode, ChildNumber, Fingerprint, Xpub};
use bitcoin::hashes::{hash160, Hash};
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Network, NetworkKind, XOnlyPublicKey};
use miniscript::{Descriptor, DescriptorPublicKey};

use crate::address::AddressDerivation;
use crate::error::{BitcoinError, Result};
use crate::recovery::RecoveryConfig;

pub fn xpub_to_x_only(xpub: &str, network: Network) -> Result<[u8; 32]> {
    let parsed =
        Xpub::from_str(xpub).map_err(|e| BitcoinError::Descriptor(format!("invalid xpub: {e}")))?;

    let is_mainnet = network == Network::Bitcoin;
    let is_mainnet_xpub = xpub.starts_with("xpub");
    if is_mainnet != is_mainnet_xpub {
        let (expected, got) = if is_mainnet {
            ("mainnet xpub", "testnet tpub")
        } else {
            ("testnet tpub", "mainnet xpub")
        };
        return Err(BitcoinError::Descriptor(format!(
            "expected {expected} but got {got}"
        )));
    }

    Ok(parsed.to_x_only_pub().serialize())
}

pub struct DescriptorExport {
    pub descriptor: String,
    pub checksum: String,
    pub fingerprint: String,
    pub network: Network,
}

impl DescriptorExport {
    pub fn from_derivation(derivation: &AddressDerivation, account: u32) -> Result<Self> {
        let network = derivation.network();
        let fingerprint = derivation.master_fingerprint()?;
        let xpub = derivation.account_xpub(account)?;

        let coin_type = crate::address::coin_type(network);

        let descriptor = format!("tr([{fingerprint}/86'/{coin_type}'/{account}']{xpub}/0/*)");

        let (descriptor, checksum) = canonicalize_descriptor(&descriptor)?;

        Ok(Self {
            descriptor,
            checksum,
            fingerprint: fingerprint.to_string(),
            network,
        })
    }

    pub fn from_frost_wallet(
        group_pubkey: &[u8; 32],
        chaincode: &[u8; 32],
        recovery: Option<&RecoveryConfig>,
        network: Network,
    ) -> Result<Self> {
        let xonly = XOnlyPublicKey::from_slice(group_pubkey)
            .map_err(|e| BitcoinError::Descriptor(format!("invalid group pubkey: {e}")))?;
        let fingerprint = Self::pubkey_fingerprint(group_pubkey);

        let (descriptor, checksum) = match recovery {
            None => {
                // #487 PR 4/4: emit a BIP-86-style HD taproot descriptor over
                // the FROST group's own xpub (built from `chaincode`) so
                // `/0/*` and `/1/*` derive distinct receive- and
                // change-address chains. Downstream wallets walk the xpub
                // with the standard BIP-32 rules, and the FROST signing loop
                // applies the matching composite tweak (PR 2 + PR 3) at
                // spend time.
                //
                // The xpub is the depth-0 group key itself. Groups on the legacy
                // chaincode keep the nominal BIP-86 origin their stored
                // descriptors already carry; any other chaincode gets a bare
                // `[fp]` origin, which is what a depth-0 key's origin is.
                let xpub = group_xpub_string(group_pubkey, chaincode, network)?;
                let origin = if *chaincode == keep_core::frost_bip32::legacy_chaincode(group_pubkey)
                {
                    let coin_type = if network == Network::Bitcoin { 0 } else { 1 };
                    format!("{fingerprint}/86'/{coin_type}'/0'")
                } else {
                    fingerprint.clone()
                };
                canonicalize_descriptor(&format!("tr([{origin}]{xpub}/0/*)"))?
            }
            Some(config) => {
                let output = config.build_with_internal_key(&xonly)?;
                canonicalize_descriptor(&output.descriptor)?
            }
        };

        Ok(Self {
            descriptor,
            checksum,
            fingerprint,
            network,
        })
    }

    pub fn pubkey_fingerprint(pubkey: &[u8; 32]) -> String {
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed[1..].copy_from_slice(pubkey);
        let h = hash160::Hash::hash(&compressed);
        hex::encode(&h[..4])
    }

    /// Return the raw Base58Check-encoded xpub string that
    /// [`Self::from_frost_wallet`] wraps into its BIP-86 descriptor. Exposed
    /// so callers exporting to other wallets (Sparrow, Electrum, BDK) can
    /// hand off just the xpub without also parsing back the wrapping
    /// descriptor.
    pub fn frost_group_xpub(
        group_pubkey: &[u8; 32],
        chaincode: &[u8; 32],
        network: Network,
    ) -> Result<String> {
        group_xpub_string(group_pubkey, chaincode, network)
    }

    pub fn external_descriptor(&self) -> &str {
        &self.descriptor
    }

    pub fn internal_descriptor(&self) -> Result<String> {
        let body = keep_core::descriptor::rewrite_trailing_zero_to_one(self.descriptor_body());
        let (canonical, _) = canonicalize_descriptor(&body)?;
        Ok(canonical)
    }

    pub fn is_single_chain(&self) -> bool {
        let body = self.descriptor_body();
        !keep_core::descriptor::has_single_path_tail(body)
            && !keep_core::descriptor::has_multipath_marker(body)
    }

    fn descriptor_body(&self) -> &str {
        self.descriptor
            .split('#')
            .next()
            .unwrap_or(&self.descriptor)
    }

    pub fn multipath_descriptor(&self) -> Result<String> {
        multipath_from_external(&self.descriptor)
    }

    pub fn to_sparrow_json(&self, name: &str) -> Result<String> {
        if self.is_single_chain() {
            return Err(BitcoinError::Descriptor(
                "single-chain descriptor cannot be exported to Sparrow: external and change paths would collide causing address reuse".into(),
            ));
        }
        let internal = self.internal_descriptor()?;
        let derivation = match key_origin_path(&self.descriptor) {
            Some(path) if path.is_empty() => "m".to_string(),
            Some(path) => format!("m/{path}"),
            None => format!(
                "m/86'/{}'/0'",
                if self.network == Network::Bitcoin {
                    0
                } else {
                    1
                }
            ),
        };

        let json = serde_json::json!({
            "name": name,
            "network": match self.network {
                Network::Bitcoin => "mainnet",
                Network::Testnet => "testnet",
                Network::Signet => "signet",
                Network::Regtest => "regtest",
                _ => "unknown",
            },
            "keystore": {
                "type": "bip39",
                "derivation": derivation,
            },
            "outputDescriptor": self.descriptor,
            "changeDescriptor": internal,
        });

        serde_json::to_string_pretty(&json).map_err(|e| BitcoinError::Descriptor(e.to_string()))
    }
}

/// Build a BIP-389 multipath descriptor from a single-path external descriptor.
///
/// Rewrites every trailing `/0/*` key derivation to `/<0;1>/*`. Matching is
/// anchored so only a `/0/*` that terminates a key expression (immediately
/// followed by `,` or `)`, and preceded by a non-`/` character) is rewritten;
/// occurrences inside longer paths or origin info are left alone. Descriptors
/// containing a terminating `/1/*` (internal) path, or already holding
/// `<1;0>` (reverse-order multipath), are rejected rather than silently
/// coerced: swapping external and change order would produce divergent
/// receive/change mappings across co-signers.
pub fn multipath_from_external(external: &str) -> Result<String> {
    let body = external.split('#').next().unwrap_or(external);

    if keep_core::descriptor::contains_tail(body, '1') {
        return Err(BitcoinError::Descriptor(
            "descriptor contains /1/* internal path; expected external /0/* or multipath".into(),
        ));
    }
    if body.contains("<1;0>") {
        return Err(BitcoinError::Descriptor(
            "descriptor uses <1;0> multipath order; reorder to <0;1> before building".into(),
        ));
    }

    let normalized = keep_core::descriptor::rewrite_trailing_zero_star(body);

    let (canonical, _) = canonicalize_descriptor(&normalized)?;
    Ok(canonical)
}

/// Derive the `script_pubkey` for a definite (non-ranged) descriptor string.
/// Used to bind a supplied [`crate::RecoveryOutput`] to the descriptor
/// identified by a canonical hash before sweeping its coins. A recovery output
/// is by definition a single, non-ranged output, so a ranged descriptor is
/// rejected rather than silently resolved at an arbitrary index.
pub fn descriptor_script_pubkey(descriptor: &str) -> Result<bitcoin::ScriptBuf> {
    let parsed = parse_definite_descriptor(descriptor)?;
    Ok(parsed.script_pubkey())
}

/// Derive the address for a definite (non-ranged) descriptor string on
/// `network`. Used to pick the sweep destination from a finalized FROST wallet
/// descriptor, which is definite (`tr(<xonly>,<tree>)`, no wildcard).
pub fn descriptor_address(descriptor: &str, network: Network) -> Result<bitcoin::Address> {
    let parsed = parse_definite_descriptor(descriptor)?;
    parsed
        .address(network)
        .map_err(|e| BitcoinError::Descriptor(format!("address derivation failed: {e}")))
}

/// Resolve a ranged OR definite descriptor at a concrete derivation `index` and
/// return its address on `network`. Unlike [`descriptor_address`], this accepts
/// a ranged descriptor (`.../0/*`) by resolving it at `index` rather than
/// rejecting it. Used to pick the single deterministic migration-sweep
/// destination for a successor FROST wallet descriptor: `index` 0 is the first
/// external `/0/0` receive address, which both proposer and responder derive
/// identically from the same persisted descriptor.
pub fn descriptor_address_at_index(
    descriptor: &str,
    network: Network,
    index: u32,
) -> Result<bitcoin::Address> {
    let parsed = parse_descriptor_body(descriptor)?;
    parsed
        .at_derivation_index(index)
        .map_err(|e| BitcoinError::Descriptor(format!("definite descriptor: {e}")))?
        .address(network)
        .map_err(|e| BitcoinError::Descriptor(format!("address derivation failed: {e}")))
}

/// Derive the change (internal, `/1/*`) `script_pubkey` at `index` from a
/// BIP-86 external descriptor (`.../0/*`), applying the same `/0/* -> /1/*`
/// rewrite as [`DescriptorExport::internal_descriptor`].
///
/// This is the single source of truth for "does this output pay to the
/// wallet's own change branch". Callers compare the returned script against a
/// PSBT output's `script_pubkey` (which is consensus-committed) rather than
/// trusting the attacker-suppliable key-origin metadata in a PSBT output, which
/// otherwise lets a payment to an attacker's address masquerade as change.
pub fn change_script_at_index(
    external_descriptor: &str,
    network: Network,
    index: u32,
) -> Result<bitcoin::ScriptBuf> {
    let parsed = parse_descriptor_body(external_descriptor)?;
    if parsed.is_multipath() {
        // BIP-389 multipath (`<0;1>`): the change branch is the second
        // single-path descriptor. keep only builds/accepts external-first
        // (`<0;1>`) order (see `multipath_from_external`).
        if !multipath_has_two_branches(&parsed) {
            return Err(BitcoinError::Descriptor(
                "a multipath descriptor must name exactly a receive and a change branch".into(),
            ));
        }
        let singles = parsed
            .into_single_descriptors()
            .map_err(|e| BitcoinError::Descriptor(format!("multipath descriptor: {e}")))?;
        let change = singles.get(1).ok_or_else(|| {
            BitcoinError::Descriptor("multipath descriptor missing change branch".into())
        })?;
        return Ok(change
            .at_derivation_index(index)
            .map_err(|e| BitcoinError::Descriptor(format!("definite descriptor: {e}")))?
            .script_pubkey());
    }
    let body = external_descriptor
        .split('#')
        .next()
        .unwrap_or(external_descriptor);
    let internal_body = keep_core::descriptor::rewrite_trailing_zero_to_one(body);
    let (internal, _) = canonicalize_descriptor(&internal_body)?;
    Ok(descriptor_address_at_index(&internal, network, index)?.script_pubkey())
}

/// Build the raw Base58Check-encoded xpub for a FROST group by combining its
/// x-only pubkey (lifted to its +even secp256k1 point) with `chaincode`.
/// Depth 0, no parent, child number 0: this is the group's own xpub, not a
/// derivation of anything above it.
///
/// Downstream wallets consume the xpub through the normal BIP-32 rules, and
/// keep-frost-net's sign path applies the matching composite tweak (PR 2 +
/// PR 3) so a `/0/N` receive-address spend produces a signature that BIP-340
/// verifies against the address's key.
fn group_xpub_string(
    group_pubkey: &[u8; 32],
    chaincode: &[u8; 32],
    network: Network,
) -> Result<String> {
    let network_kind = if network == Network::Bitcoin {
        NetworkKind::Main
    } else {
        NetworkKind::Test
    };
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..].copy_from_slice(group_pubkey);
    let public_key = PublicKey::from_slice(&compressed)
        .map_err(|e| BitcoinError::Descriptor(format!("group pubkey not on curve: {e}")))?;
    let chain_code = ChainCode::from(*chaincode);
    let xpub = Xpub {
        network: network_kind,
        depth: 0,
        parent_fingerprint: Fingerprint::from([0u8; 4]),
        child_number: ChildNumber::from_normal_idx(0)
            .map_err(|e| BitcoinError::Descriptor(format!("child number 0: {e}")))?,
        public_key,
        chain_code,
    };
    Ok(xpub.to_string())
}

fn parse_definite_descriptor(
    descriptor: &str,
) -> Result<Descriptor<miniscript::DefiniteDescriptorKey>> {
    let parsed = parse_descriptor_body(descriptor)?;
    if parsed.has_wildcard() {
        return Err(BitcoinError::Descriptor(
            "descriptor is ranged; expected a definite output".into(),
        ));
    }
    parsed
        .at_derivation_index(0)
        .map_err(|e| BitcoinError::Descriptor(format!("definite descriptor: {e}")))
}

/// Whether every multipath key of `parsed` names exactly two branches, checked
/// before it is expanded into one descriptor per branch, which miniscript does
/// not bound and which costs the square of the branch count.
pub(crate) fn multipath_has_two_branches(parsed: &Descriptor<DescriptorPublicKey>) -> bool {
    use miniscript::ForEachKey;
    !parsed.for_any_key(|key| {
        matches!(key, DescriptorPublicKey::MultiXPub(x) if x.derivation_paths.paths().len() != 2)
    })
}

fn parse_descriptor_body(descriptor: &str) -> Result<Descriptor<DescriptorPublicKey>> {
    let body = descriptor.split('#').next().unwrap_or(descriptor);
    body.parse()
        .map_err(|e| BitcoinError::Descriptor(format!("invalid descriptor: {e}")))
}

/// The master fingerprint a wallet puts in a PSBT for a taproot descriptor's
/// internal key: its origin's fingerprint, or the key's own when it has none.
pub fn key_path_fingerprint(descriptor: &str) -> Result<Fingerprint> {
    match parse_descriptor_body(descriptor)? {
        Descriptor::Tr(tr) => Ok(tr.internal_key().master_fingerprint()),
        _ => Err(BitcoinError::Descriptor("not a taproot descriptor".into())),
    }
}

/// The origin path of a taproot descriptor's extended internal key, if it has
/// one: empty for a bare `[fp]` origin.
fn key_origin_path(descriptor: &str) -> Option<bitcoin::bip32::DerivationPath> {
    let Ok(Descriptor::Tr(tr)) = parse_descriptor_body(descriptor) else {
        return None;
    };
    let origin = match tr.internal_key() {
        DescriptorPublicKey::XPub(x) => x.origin.as_ref(),
        DescriptorPublicKey::MultiXPub(x) => x.origin.as_ref(),
        DescriptorPublicKey::Single(_) => None,
    };
    origin.map(|(_, path)| path.clone())
}

/// The x-only key of a key-only taproot `tr(xpub/0/*)` descriptor, for a caller
/// to check whose wallet it is. Refused for any other shape, a script tree in
/// particular, since a leaf can hand its outputs to another key.
pub fn key_only_taproot_xpub_key(descriptor: &str) -> Result<[u8; 33]> {
    let Descriptor::Tr(tr) = parse_descriptor_body(descriptor)? else {
        return Err(BitcoinError::Descriptor("not a taproot descriptor".into()));
    };
    if tr.tap_tree().is_some() {
        return Err(BitcoinError::Descriptor(
            "the descriptor has a script tree; only a key-only tr() descriptor is accepted".into(),
        ));
    }
    let DescriptorPublicKey::XPub(x) = tr.internal_key() else {
        return Err(BitcoinError::Descriptor(
            "the descriptor's key is not a single extended key".into(),
        ));
    };
    if x.derivation_path.as_ref() != [ChildNumber::from_normal_idx(0).expect("0 is normal")]
        || x.wildcard != miniscript::descriptor::Wildcard::Unhardened
    {
        return Err(BitcoinError::Descriptor(
            "the descriptor must end in /0/*, the receive branch".into(),
        ));
    }
    Ok(x.xkey.public_key.serialize())
}

fn canonicalize_descriptor(body: &str) -> Result<(String, String)> {
    let parsed = parse_descriptor_body(body)?;
    let canonical = parsed.to_string();
    let (_, checksum) = canonical.rsplit_once('#').ok_or_else(|| {
        BitcoinError::Descriptor("rust-miniscript returned descriptor without checksum".into())
    })?;
    let checksum = checksum.to_string();
    Ok((canonical, checksum))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keep_core::frost_bip32::legacy_chaincode;

    #[test]
    fn test_descriptor_export() {
        let secret = [1u8; 32];
        let derivation = AddressDerivation::new(&secret, Network::Testnet).unwrap();

        let export = DescriptorExport::from_derivation(&derivation, 0).unwrap();

        assert!(export.descriptor.contains("tr("));
        assert!(export.descriptor.contains("86'/1'/0'"));
        assert!(export.descriptor.contains("#"));
    }

    #[test]
    fn test_descriptor_address_for_definite_frost_wallet() {
        use crate::recovery::{RecoveryTier, SpendingTier};

        let group = test_group_pubkey();
        let config = RecoveryConfig {
            primary: SpendingTier {
                keys: vec![test_keypair(1)],
                threshold: 1,
            },
            recovery_tiers: vec![RecoveryTier {
                keys: vec![test_keypair(2)],
                threshold: 1,
                timelock_months: 6,
            }],
            network: Network::Testnet,
        };
        // Real wallet descriptors are definite: tr(<xonly>,<tree>), no wildcard.
        let export = DescriptorExport::from_frost_wallet(
            &group,
            &legacy_chaincode(&group),
            Some(&config),
            Network::Testnet,
        )
        .unwrap();

        let addr = descriptor_address(&export.descriptor, Network::Testnet).unwrap();
        assert!(addr.to_string().starts_with("tb1p"));

        let spk = descriptor_script_pubkey(&export.descriptor).unwrap();
        assert_eq!(addr.script_pubkey(), spk);
    }

    #[test]
    fn test_descriptor_address_rejects_ranged_descriptor() {
        let secret = [7u8; 32];
        let derivation = AddressDerivation::new(&secret, Network::Testnet).unwrap();
        let export = DescriptorExport::from_derivation(&derivation, 0).unwrap();
        let err = descriptor_address(&export.descriptor, Network::Testnet).unwrap_err();
        assert!(err.to_string().contains("ranged"));
    }

    #[test]
    fn test_internal_descriptor() {
        let secret = [2u8; 32];
        let derivation = AddressDerivation::new(&secret, Network::Testnet).unwrap();

        let export = DescriptorExport::from_derivation(&derivation, 0).unwrap();
        let internal = export.internal_descriptor().unwrap();

        assert!(internal.contains("/1/*)"));
    }

    #[test]
    fn test_sparrow_export() {
        let secret = [3u8; 32];
        let derivation = AddressDerivation::new(&secret, Network::Testnet).unwrap();

        let export = DescriptorExport::from_derivation(&derivation, 0).unwrap();
        let json = export.to_sparrow_json("test-wallet").unwrap();

        assert!(json.contains("test-wallet"));
        assert!(json.contains("testnet"));
    }

    /// #487 PR 4: the address a downstream wallet derives from the emitted
    /// descriptor at `/0/N` MUST have the x-only pubkey that
    /// `keep_core::frost::bip32_signing::derive_child(group, chaincode, &[0, N])`
    /// produces. If these ever drift, wallets receive to addresses that
    /// keep cannot sign for. Cross-check by pinning the descriptor and
    /// deriving both sides for a few leaves.
    #[test]
    fn descriptor_addresses_match_bip32_signing_derivation() {
        use bitcoin::bip32::{ChildNumber, DerivationPath, Xpub};
        use bitcoin::secp256k1::Secp256k1;
        use keep_core::frost::bip32_signing::derive_child;

        let group = test_group_pubkey();
        let export = DescriptorExport::from_frost_wallet(
            &group,
            &legacy_chaincode(&group),
            None,
            Network::Testnet,
        )
        .unwrap();

        // Extract the xpub embedded in the descriptor.
        let xpub_str =
            DescriptorExport::frost_group_xpub(&group, &legacy_chaincode(&group), Network::Testnet)
                .unwrap();
        let xpub: Xpub = xpub_str.parse().unwrap();
        assert!(
            export.descriptor.contains(xpub_str.as_str()),
            "descriptor must embed the exact frost_group_xpub value"
        );

        let secp = Secp256k1::verification_only();
        for leaf in [0u32, 1, 5, 100] {
            let child_pubkey_bip32_signing =
                derive_child(&group, &legacy_chaincode(&group), &[0, leaf])
                    .unwrap()
                    .child_pubkey;

            let path = DerivationPath::from(vec![
                ChildNumber::from_normal_idx(0).unwrap(),
                ChildNumber::from_normal_idx(leaf).unwrap(),
            ]);
            let derived_xpub = xpub.derive_pub(&secp, &path).unwrap();
            let child_pubkey_descriptor = derived_xpub.public_key.x_only_public_key().0.serialize();

            assert_eq!(
                child_pubkey_descriptor, child_pubkey_bip32_signing,
                "leaf {leaf}: descriptor-derived key MUST equal FROST-signing child"
            );

            let change_pubkey_bip32_signing =
                derive_child(&group, &legacy_chaincode(&group), &[1, leaf])
                    .unwrap()
                    .child_pubkey;

            let change_path = DerivationPath::from(vec![
                ChildNumber::from_normal_idx(1).unwrap(),
                ChildNumber::from_normal_idx(leaf).unwrap(),
            ]);
            let derived_change_xpub = xpub.derive_pub(&secp, &change_path).unwrap();
            let change_pubkey_descriptor = derived_change_xpub
                .public_key
                .x_only_public_key()
                .0
                .serialize();

            assert_eq!(
                change_pubkey_descriptor, change_pubkey_bip32_signing,
                "leaf {leaf}: CHANGE-chain descriptor-derived key MUST equal FROST-signing child"
            );
        }
    }

    #[test]
    fn change_script_at_index_uses_internal_branch() {
        let group = test_group_pubkey();
        let export = DescriptorExport::from_frost_wallet(
            &group,
            &legacy_chaincode(&group),
            None,
            Network::Testnet,
        )
        .unwrap();
        let external = export.external_descriptor();
        let net = Network::Testnet;

        let change0 = change_script_at_index(external, net, 0).unwrap();
        // Change (`/1/0`) must differ from the external receive script (`/0/0`).
        let recv0 = descriptor_address_at_index(external, net, 0)
            .unwrap()
            .script_pubkey();
        assert_ne!(change0, recv0, "change /1/0 must differ from receive /0/0");
        // And must equal the internal descriptor derived at the same index.
        let internal = export.internal_descriptor().unwrap();
        let internal0 = descriptor_address_at_index(&internal, net, 0)
            .unwrap()
            .script_pubkey();
        assert_eq!(change0, internal0);
        // Distinct indices produce distinct change scripts.
        assert_ne!(change0, change_script_at_index(external, net, 1).unwrap());

        // A BIP-389 multipath (`<0;1>`) descriptor resolves the same change
        // branch as the single-path external form.
        let multipath = export.multipath_descriptor().unwrap();
        assert_eq!(change0, change_script_at_index(&multipath, net, 0).unwrap());
        assert_eq!(
            change_script_at_index(external, net, 3).unwrap(),
            change_script_at_index(&multipath, net, 3).unwrap()
        );
    }

    #[test]
    fn change_script_at_index_accepts_definite_descriptor() {
        // A definite (non-ranged) taproot descriptor has no /0/* tail: it reuses
        // one script, so change is index-independent. It must be accepted, not
        // rejected, and never index-dependent.
        let group = test_group_pubkey();
        let xonly_hex: String = group.iter().map(|b| format!("{b:02x}")).collect();
        let definite = format!("tr({xonly_hex})");
        let net = Network::Testnet;
        let s0 = change_script_at_index(&definite, net, 0).unwrap();
        let s7 = change_script_at_index(&definite, net, 7).unwrap();
        assert_eq!(s0, s7, "definite descriptor is index-independent");
    }

    /// #487 PR 4: the mainnet output users actually ship uses BIP-86
    /// `coin_type` 0 and an `xpub` (not tpub) prefix. Testnet/Signet tests
    /// exercise `coin_type` 1 only, so pin the mainnet branch explicitly.
    #[test]
    fn frost_wallet_mainnet_descriptor_uses_coin_type_0() {
        let group = test_group_pubkey();
        let export = DescriptorExport::from_frost_wallet(
            &group,
            &legacy_chaincode(&group),
            None,
            Network::Bitcoin,
        )
        .unwrap();

        let fingerprint = export.fingerprint;
        assert!(
            export
                .descriptor
                .starts_with(&format!("tr([{fingerprint}/86'/0'/0']")),
            "mainnet descriptor must use coin_type 0: {}",
            export.descriptor
        );
        assert!(
            export.descriptor.contains("xpub"),
            "mainnet descriptor must embed an xpub, not a tpub: {}",
            export.descriptor
        );
        assert!(
            export.descriptor.contains("/0/*)"),
            "mainnet descriptor must be a ranged external chain: {}",
            export.descriptor
        );
    }

    /// #487 PR 4: the external chain (`/0/*`) and internal chain (`/1/*`)
    /// produce distinct addresses at every leaf. This is the property that
    /// justified the whole issue (address diversity for receive vs change).
    #[test]
    fn external_and_internal_leaves_produce_distinct_addresses() {
        use bitcoin::bip32::{ChildNumber, DerivationPath, Xpub};
        use bitcoin::secp256k1::Secp256k1;

        let group = test_group_pubkey();
        let xpub_str =
            DescriptorExport::frost_group_xpub(&group, &legacy_chaincode(&group), Network::Testnet)
                .unwrap();
        let xpub: Xpub = xpub_str.parse().unwrap();
        let secp = Secp256k1::verification_only();

        for leaf in 0u32..8 {
            let ext = xpub
                .derive_pub(
                    &secp,
                    &DerivationPath::from(vec![
                        ChildNumber::from_normal_idx(0).unwrap(),
                        ChildNumber::from_normal_idx(leaf).unwrap(),
                    ]),
                )
                .unwrap()
                .public_key
                .x_only_public_key()
                .0
                .serialize();
            let int = xpub
                .derive_pub(
                    &secp,
                    &DerivationPath::from(vec![
                        ChildNumber::from_normal_idx(1).unwrap(),
                        ChildNumber::from_normal_idx(leaf).unwrap(),
                    ]),
                )
                .unwrap()
                .public_key
                .x_only_public_key()
                .0
                .serialize();
            assert_ne!(ext, int, "leaf {leaf}: external and internal must differ");
        }
    }

    fn test_group_pubkey() -> [u8; 32] {
        use bitcoin::secp256k1::{Keypair, Secp256k1};
        let secp = Secp256k1::new();
        let secret = [42u8; 32];
        let kp = Keypair::from_seckey_slice(&secp, &secret).unwrap();
        kp.x_only_public_key().0.serialize()
    }

    #[test]
    fn legacy_chaincode_wallet_golden_values() {
        use keep_core::frost::taproot::{internal_key, TaprootTweak};

        let group = test_group_pubkey();
        assert_eq!(
            hex::encode(group),
            "5be5e9478209674a96e60f1f037f6176540fd001fa1d64694770c56a7709c42c"
        );
        let chaincode = legacy_chaincode(&group);
        let net = Network::Testnet;

        assert_eq!(
            DescriptorExport::frost_group_xpub(&group, &chaincode, net).unwrap(),
            "tpubD6NzVbkrYhZ4XGBb8FhN5LCpWXaJ3fmWtGVTodD2qVbRe42xDpc42GWgLj1tf6t57pbsqMaPqEd7F7QQusq59PBRfesEQUqkJX3SpoKK3Js"
        );
        assert_eq!(
            DescriptorExport::frost_group_xpub(&group, &chaincode, Network::Bitcoin).unwrap(),
            "xpub661MyMwAqRbcFTzjg4iGsQsTBQUe4HGTLduAT59tVaqXtmNF9bkxspqr6gw78bvqKv4yDn4XJ8o4YvuoX1yqFwj8c47vixBWiZT34jytT3g"
        );

        let export = DescriptorExport::from_frost_wallet(&group, &chaincode, None, net).unwrap();
        assert_eq!(
            export.descriptor,
            "tr([9943c0d2/86'/1'/0']tpubD6NzVbkrYhZ4XGBb8FhN5LCpWXaJ3fmWtGVTodD2qVbRe42xDpc42GWgLj1tf6t57pbsqMaPqEd7F7QQusq59PBRfesEQUqkJX3SpoKK3Js/0/*)#tqpv30cu"
        );

        let receive = "tb1p0xttfvf8zd55kkue2e8n0x2327verlcytp9f4la9efz94adfkftsptkhf3";
        let change = "tb1pj6ymwtvpuv0rrk2pdmc3y9mvjf2f28ne6g7d6c40vyfgmgcn5q9sfak6ps";
        let internal = export.internal_descriptor().unwrap();
        assert_eq!(
            descriptor_address_at_index(export.external_descriptor(), net, 0)
                .unwrap()
                .to_string(),
            receive
        );
        assert_eq!(
            descriptor_address_at_index(&internal, net, 0)
                .unwrap()
                .to_string(),
            change
        );

        for (path, expected) in [([0u32, 0], receive), ([1, 0], change)] {
            let key = internal_key(&group, &chaincode, &path).unwrap();
            let spk = TaprootTweak::default().script_pubkey(&key).unwrap();
            assert_eq!(
                bitcoin::Address::from_script(&spk, net)
                    .unwrap()
                    .to_string(),
                expected
            );
        }
    }

    #[test]
    fn frost_wallet_uses_the_given_chaincode() {
        use keep_core::frost::taproot::{internal_key, TaprootTweak};

        let group = test_group_pubkey();
        let chaincode = [7u8; 32];
        let legacy = legacy_chaincode(&group);
        assert_ne!(chaincode, legacy);
        let net = Network::Testnet;

        let xpub: Xpub = DescriptorExport::frost_group_xpub(&group, &chaincode, net)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(xpub.chain_code.to_bytes(), chaincode);

        let export = DescriptorExport::from_frost_wallet(&group, &chaincode, None, net).unwrap();
        assert!(export.descriptor.contains(&xpub.to_string()));
        let internal = export.internal_descriptor().unwrap();
        let script = |cc: &[u8; 32], path: [u32; 2]| {
            TaprootTweak::default()
                .script_pubkey(&internal_key(&group, cc, &path).unwrap())
                .unwrap()
        };
        for n in [0u32, 3] {
            let receive = descriptor_address_at_index(export.external_descriptor(), net, n)
                .unwrap()
                .script_pubkey();
            let change = descriptor_address_at_index(&internal, net, n)
                .unwrap()
                .script_pubkey();
            assert_eq!(receive, script(&chaincode, [0, n]));
            assert_eq!(change, script(&chaincode, [1, n]));
            assert_ne!(receive, script(&legacy, [0, n]));
            assert_ne!(change, script(&legacy, [1, n]));
        }
    }

    #[test]
    fn other_chaincode_wallet_has_a_bare_origin_in_every_form() {
        use keep_core::frost::taproot::{internal_key, TaprootTweak};

        let group = test_group_pubkey();
        let chaincode = [7u8; 32];
        let net = Network::Testnet;
        let fp = DescriptorExport::pubkey_fingerprint(&group);
        let xpub = DescriptorExport::frost_group_xpub(&group, &chaincode, net).unwrap();
        let script = |path: [u32; 2]| {
            TaprootTweak::default()
                .script_pubkey(&internal_key(&group, &chaincode, &path).unwrap())
                .unwrap()
        };
        let body = |d: &str| d.split('#').next().unwrap().to_string();

        let export = DescriptorExport::from_frost_wallet(&group, &chaincode, None, net).unwrap();
        assert_eq!(body(&export.descriptor), format!("tr([{fp}]{xpub}/0/*)"));
        assert_eq!(
            Descriptor::<DescriptorPublicKey>::from_str(&export.descriptor)
                .unwrap()
                .to_string(),
            export.descriptor
        );

        let internal = export.internal_descriptor().unwrap();
        assert_eq!(body(&internal), format!("tr([{fp}]{xpub}/1/*)"));
        let multipath = export.multipath_descriptor().unwrap();
        assert_eq!(body(&multipath), format!("tr([{fp}]{xpub}/<0;1>/*)"));
        for n in [0u32, 4] {
            assert_eq!(
                descriptor_address_at_index(&export.descriptor, net, n)
                    .unwrap()
                    .script_pubkey(),
                script([0, n])
            );
            assert_eq!(
                descriptor_address_at_index(&internal, net, n)
                    .unwrap()
                    .script_pubkey(),
                script([1, n])
            );
            assert_eq!(
                change_script_at_index(&export.descriptor, net, n).unwrap(),
                script([1, n])
            );
            assert_eq!(
                change_script_at_index(&multipath, net, n).unwrap(),
                script([1, n])
            );
        }

        let json: serde_json::Value =
            serde_json::from_str(&export.to_sparrow_json("w").unwrap()).unwrap();
        assert_eq!(json["keystore"]["derivation"], "m");
        assert_eq!(json["outputDescriptor"], export.descriptor);
        assert_eq!(json["changeDescriptor"], internal);

        for d in [&export.descriptor, &internal, &multipath] {
            assert_eq!(key_path_fingerprint(d).unwrap().to_string(), fp);
        }
        let mut lifted = [2u8; 33];
        lifted[1..].copy_from_slice(&group);
        assert_eq!(
            key_only_taproot_xpub_key(&export.descriptor).unwrap(),
            lifted
        );
    }

    #[test]
    fn legacy_chaincode_sparrow_json_keeps_the_bip86_derivation() {
        let group = test_group_pubkey();
        for (net, coin) in [(Network::Testnet, 1), (Network::Bitcoin, 0)] {
            let export =
                DescriptorExport::from_frost_wallet(&group, &legacy_chaincode(&group), None, net)
                    .unwrap();
            let json: serde_json::Value =
                serde_json::from_str(&export.to_sparrow_json("w").unwrap()).unwrap();
            assert_eq!(json["keystore"]["derivation"], format!("m/86'/{coin}'/0'"));
        }
    }

    fn test_keypair(seed: u8) -> [u8; 32] {
        use bitcoin::secp256k1::{Keypair, Secp256k1};
        let secp = Secp256k1::new();
        let mut secret = [seed; 32];
        secret[0] = seed.wrapping_add(1);
        let kp = Keypair::from_seckey_slice(&secp, &secret).unwrap();
        kp.x_only_public_key().0.serialize()
    }

    #[test]
    fn test_frost_wallet_simple_descriptor() {
        // #487 PR 4: non-recovery FROST descriptor is now an xpub-shaped
        // BIP-86 descriptor (`tr([fp/86'/coin_type'/0']xpub/0/*)`) rather
        // than a static `tr(xonly)`, so `/0/*` and `/1/*` derive distinct
        // receive- and change-address chains.
        let group_pk = test_group_pubkey();
        let export = DescriptorExport::from_frost_wallet(
            &group_pk,
            &legacy_chaincode(&group_pk),
            None,
            Network::Testnet,
        )
        .unwrap();

        // Fingerprint is the same lift-then-hash rule as always.
        let fingerprint = DescriptorExport::pubkey_fingerprint(&group_pk);
        assert!(
            export
                .descriptor
                .starts_with(&format!("tr([{fingerprint}/86'/1'/0']")),
            "descriptor must open with the expected BIP-86 origin: got {}",
            export.descriptor
        );
        // Wraps an xpub (tpub for testnet) followed by the receive path.
        assert!(export.descriptor.contains("tpub"));
        assert!(export.descriptor.contains("/0/*)"));
        // A canonicalized checksum is appended after the descriptor body.
        assert!(export.descriptor.contains('#'));
        // #487 whole point: internal and external are no longer equal.
        assert_ne!(
            export.internal_descriptor().unwrap(),
            export.descriptor,
            "external `/0/*` and internal `/1/*` chains MUST differ (#487)"
        );
    }

    #[test]
    fn test_frost_wallet_with_recovery() {
        use crate::recovery::{RecoveryTier, SpendingTier};

        let group_pk = test_group_pubkey();
        let pk1 = test_keypair(1);
        let pk2 = test_keypair(2);

        let config = RecoveryConfig {
            primary: SpendingTier {
                keys: vec![pk1],
                threshold: 1,
            },
            recovery_tiers: vec![RecoveryTier {
                keys: vec![pk2],
                threshold: 1,
                timelock_months: 6,
            }],
            network: Network::Testnet,
        };

        let export = DescriptorExport::from_frost_wallet(
            &group_pk,
            &legacy_chaincode(&group_pk),
            Some(&config),
            Network::Testnet,
        )
        .unwrap();

        let xonly = XOnlyPublicKey::from_slice(&group_pk).unwrap();
        assert!(export.descriptor.starts_with(&format!("tr({xonly},")));
        assert!(export.descriptor.contains("older("));
        assert!(export.descriptor.contains('#'));
    }

    #[test]
    fn test_xpub_to_x_only_testnet() {
        use bitcoin::bip32::{Xpriv, Xpub};
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        let secret = [42u8; 32];

        let xpriv = Xpriv::new_master(Network::Testnet, &secret).unwrap();
        let xpub = Xpub::from_priv(&secp, &xpriv);
        let xpub_str = xpub.to_string();

        let result = xpub_to_x_only(&xpub_str, Network::Testnet).unwrap();
        let result_xonly = XOnlyPublicKey::from_slice(&result).unwrap();

        assert_eq!(result_xonly, xpub.to_x_only_pub());
    }

    #[test]
    fn test_xpub_to_x_only_invalid() {
        assert!(xpub_to_x_only("not-an-xpub", Network::Testnet).is_err());
    }

    #[test]
    fn test_xpub_to_x_only_network_mismatch() {
        use bitcoin::bip32::{Xpriv, Xpub};
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        let xpriv = Xpriv::new_master(Network::Testnet, &[42u8; 32]).unwrap();
        let xpub = Xpub::from_priv(&secp, &xpriv);
        let xpub_str = xpub.to_string();

        assert!(xpub_to_x_only(&xpub_str, Network::Bitcoin).is_err());
    }

    #[test]
    fn test_multipath_rewrites_single_key() {
        let out = multipath_from_external("tr(xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/0/*)").unwrap();
        let body = out.split('#').next().unwrap();
        assert!(body.ends_with("/<0;1>/*)"));
        assert!(!body.contains("/0/*)"));
    }

    #[test]
    fn test_multipath_preserves_already_multipath() {
        let out = multipath_from_external(
            "tr(xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/<0;1>/*)",
        )
        .unwrap();
        let body = out.split('#').next().unwrap();
        assert!(body.ends_with("/<0;1>/*)"));
        assert_eq!(body.matches("<0;1>").count(), 1);
    }

    #[test]
    fn test_multipath_normalizes_mixed_multisig() {
        let xpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
        let input = format!("wsh(sortedmulti(2,{xpub}/<0;1>/*,{xpub}/0/*))");
        let out = multipath_from_external(&input).unwrap();
        let body = out.split('#').next().unwrap();
        assert_eq!(body.matches("<0;1>").count(), 2);
        assert!(!body.contains("/0/*,"));
        assert!(!body.contains("/0/*)"));
    }

    #[test]
    fn test_multipath_leaves_origin_info_alone() {
        let out = multipath_from_external(
            "tr([deadbeef/86'/0'/0']xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/0/*)",
        )
        .unwrap();
        let body = out.split('#').next().unwrap();
        assert!(body.contains("[deadbeef/86'/0'/0']"));
        assert!(body.ends_with("/<0;1>/*)"));
    }

    #[test]
    fn test_multipath_does_not_mangle_nested_paths() {
        // xpub/0/0/*) must become xpub/0/<0;1>/*), not xpub/<0;1>/*.
        let input = "tr(xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/0/0/*)";
        let out = multipath_from_external(input).unwrap();
        let body = out.split('#').next().unwrap();
        assert!(body.ends_with("/0/<0;1>/*)"));
    }

    #[test]
    fn test_multipath_no_derivation_tail_unchanged() {
        // Bare descriptor with no /0/* tail: body should be unchanged aside
        // from the appended checksum.
        let xpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
        let input = format!("tr({xpub})");
        let out = multipath_from_external(&input).unwrap();
        let body = out.split('#').next().unwrap();
        assert_eq!(body, input);
    }

    #[test]
    fn test_multipath_rejects_internal_only_descriptor() {
        let err = multipath_from_external("tr(xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/1/*)");
        assert!(err.is_err());
    }

    #[test]
    fn test_multipath_rejects_reverse_order_marker() {
        let xpub = "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz";
        let input = format!("wsh(sortedmulti(2,{xpub}/<1;0>/*,{xpub}/<0;1>/*))");
        let err = multipath_from_external(&input).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("<1;0>"), "unexpected error: {msg}");
    }

    #[test]
    fn test_descriptor_round_trips_through_miniscript() {
        use crate::recovery::{RecoveryTier, SpendingTier};
        use bitcoin::secp256k1::{Keypair, Secp256k1};
        use miniscript::{Descriptor, DescriptorPublicKey};

        let secp = Secp256k1::new();
        let seeded = |seed: u8| -> [u8; 32] {
            let kp = Keypair::from_seckey_slice(&secp, &[seed; 32]).unwrap();
            kp.x_only_public_key().0.serialize()
        };

        let group_pk = seeded(0x42);
        let primary_pk = seeded(0x10);
        let recovery1_pk = seeded(0x20);
        let recovery2_pk = seeded(0x30);

        let config = RecoveryConfig {
            primary: SpendingTier {
                keys: vec![primary_pk, group_pk],
                threshold: 2,
            },
            recovery_tiers: vec![
                RecoveryTier {
                    keys: vec![recovery1_pk],
                    threshold: 1,
                    timelock_months: 6,
                },
                RecoveryTier {
                    keys: vec![recovery2_pk],
                    threshold: 1,
                    timelock_months: 12,
                },
            ],
            network: Network::Signet,
        };

        let export = DescriptorExport::from_frost_wallet(
            &group_pk,
            &legacy_chaincode(&group_pk),
            Some(&config),
            Network::Signet,
        )
        .unwrap();

        let external = export.external_descriptor().to_string();

        let external_roundtrip = Descriptor::<DescriptorPublicKey>::from_str(&external)
            .unwrap()
            .to_string();
        assert_eq!(external, external_roundtrip);

        let (_, emitted_checksum) = external.rsplit_once('#').unwrap();
        assert_eq!(emitted_checksum.len(), 8);
        assert!(
            emitted_checksum
                .chars()
                .all(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(c)),
            "checksum {emitted_checksum} contains non-BIP-380 charset chars"
        );
    }

    #[test]
    fn test_reference_descriptor_canonical_form() {
        // Guards against accidental miniscript version bumps that shift
        // canonical descriptor formatting. The emitted descriptor string is a
        // consensus value across FROST peers; if this literal changes, mixed
        // miniscript versions will break descriptor coordination.
        // secp256k1 generator point G x-coordinate; stable, known-valid x-only key.
        let xonly = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let expected =
            "tr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)#gxjkeue2";
        let (canonical, _) = canonicalize_descriptor(&format!("tr({xonly})")).unwrap();
        assert_eq!(canonical, expected);
    }

    #[test]
    fn test_frost_wallet_descriptor_has_checksum() {
        let group_pk = test_group_pubkey();
        let export = DescriptorExport::from_frost_wallet(
            &group_pk,
            &legacy_chaincode(&group_pk),
            None,
            Network::Testnet,
        )
        .unwrap();

        assert!(export.descriptor.contains('#'));
        assert_eq!(export.checksum.len(), 8);

        let parts: Vec<&str> = export.descriptor.split('#').collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1], export.checksum);
    }

    #[test]
    fn test_frost_wallet_descriptor_round_trips_for_every_tier_count() {
        use crate::recovery::{RecoveryTier, SpendingTier, MAX_RECOVERY_TIERS};
        let group_pk = test_group_pubkey();
        let xonly = XOnlyPublicKey::from_slice(&group_pk).unwrap();
        let primaries = [
            SpendingTier {
                keys: vec![test_keypair(1)],
                threshold: 1,
            },
            SpendingTier {
                keys: vec![test_keypair(12), test_keypair(13)],
                threshold: 2,
            },
        ];
        for primary in primaries {
            let multisig = primary.keys.len() > 1;
            for count in 1..=MAX_RECOVERY_TIERS as u8 {
                let label = format!("{count} tiers, multisig primary {multisig}");
                let config = RecoveryConfig {
                    primary: primary.clone(),
                    recovery_tiers: (0..count)
                        .map(|i| RecoveryTier {
                            keys: vec![test_keypair(i + 2)],
                            threshold: 1,
                            timelock_months: u32::from(i) + 1,
                        })
                        .collect(),
                    network: Network::Testnet,
                };
                let export = DescriptorExport::from_frost_wallet(
                    &group_pk,
                    &legacy_chaincode(&group_pk),
                    Some(&config),
                    Network::Testnet,
                )
                .unwrap_or_else(|e| panic!("{label}: {e}"));
                let (reparsed, _) = canonicalize_descriptor(&export.descriptor)
                    .unwrap_or_else(|e| panic!("{label}: {e}"));
                assert_eq!(reparsed, export.descriptor, "{label}");
                let built = config.build_with_internal_key(&xonly).unwrap();
                assert_eq!(
                    export.descriptor.split('#').next().unwrap(),
                    built.descriptor,
                    "{label}"
                );
                assert_eq!(
                    descriptor_script_pubkey(&export.descriptor).unwrap(),
                    built.address.script_pubkey(),
                    "{label}"
                );
            }
        }
    }

    const KEY_PATH_TPUB: &str = "tpubD6NzVbkrYhZ4WQHLqSV4jKSeq7vFdshVWVsHhCZ51JStmE4yj8veR68634WARc4gUc1KVXCH645dzT5JSRZBaKBA7ZyQaToouuHWLqTVpU1";

    #[test]
    fn key_path_fingerprint_is_the_origin_fingerprint() {
        let desc = format!("tr([8a183747/86'/1'/0']{KEY_PATH_TPUB}/0/*)");
        assert_eq!(key_path_fingerprint(&desc).unwrap().to_string(), "8a183747");
        let bare = format!("tr([8a183747]{KEY_PATH_TPUB}/0/*)");
        assert_eq!(key_path_fingerprint(&bare).unwrap().to_string(), "8a183747");
    }

    #[test]
    fn key_path_fingerprint_without_an_origin_is_the_keys_own() {
        let own = Xpub::from_str(KEY_PATH_TPUB).unwrap().fingerprint();
        let desc = format!("tr({KEY_PATH_TPUB}/0/*)");
        assert_eq!(key_path_fingerprint(&desc).unwrap(), own);
    }

    #[test]
    fn key_path_fingerprint_refuses_a_non_taproot_descriptor() {
        let desc = format!("wpkh([8a183747]{KEY_PATH_TPUB}/0/*)");
        assert!(key_path_fingerprint(&desc).is_err());
    }
}
