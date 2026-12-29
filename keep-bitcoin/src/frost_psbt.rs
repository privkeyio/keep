// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! PSBTs that spend a FROST group's own taproot outputs on the key path.
//!
//! A group's wallet descriptor is either `tr([fp/86'/coin'/0']<group xpub>/0/*)`
//! or `tr([fp]<group xpub>/0/*)` (keep's BIP-86 wallet: the xpub is the depth-0
//! group key with a chaincode, so a key origin's last two steps are the path below
//! the group key) or `tr(<group>, <recovery tree>)`. [`FrostWallet`] finds the
//! inputs that spend one of those outputs, checking the spent scriptPubKey rather
//! than trusting the PSBT's key origins, and recognizes change the same way.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, KeySource};
use bitcoin::hashes::Hash;
use bitcoin::psbt::{Input, Output, Psbt};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::Signature as TaprootSignature;
use bitcoin::{Address, Network, ScriptBuf, TxOut};
use keep_core::frost::taproot::{self, TaprootTweak};
use miniscript::descriptor::{Descriptor, DescriptorPublicKey};
use std::collections::BTreeMap;
use std::str::FromStr;
use zeroize::Zeroizing;

type TapKeyOrigins =
    BTreeMap<bitcoin::XOnlyPublicKey, (Vec<bitcoin::taproot::TapLeafHash>, KeySource)>;

/// How the group signs an input: the path below the group key, the chaincode
/// it derives under and the BIP-341 tweak.
type GroupSpend = (Vec<u32>, [u8; 32], TaprootTweak);

use crate::address::coin_type;
use crate::descriptor::{descriptor_address_at_index, DescriptorExport};
use crate::error::{BitcoinError, Result};
use crate::psbt::{
    requested_sighash_type, OutputInfo, PsbtAnalysis, CHANGE_INDEX_LIMIT, MAX_PSBT_WALLET_ORIGINS,
    MAX_WALLET_ORIGINS,
};

/// One input the group signs: the path below the group key and the chaincode
/// it derives under (unused for the group key itself), the BIP-341 tweak, the
/// scriptPubKey it spends and the sighash type the PSBT asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPathSpend {
    pub input: usize,
    pub path: Vec<u32>,
    pub chaincode: [u8; 32],
    pub tweak: TaprootTweak,
    pub script_pubkey: ScriptBuf,
    pub sighash_type: TapSighashType,
}

/// The chaincode of the group xpub a `tr(<xpub>...)` descriptor derives from, or
/// `None` when its internal key is not an extended key. The xpub must be the
/// group key itself: depth 0, its key the even lift of `group`.
pub fn descriptor_chaincode(group: &[u8; 32], descriptor: &str) -> Result<Option<[u8; 32]>> {
    let body = descriptor.split('#').next().unwrap_or(descriptor);
    let parsed: Descriptor<DescriptorPublicKey> = body
        .parse()
        .map_err(|e| BitcoinError::Descriptor(format!("invalid descriptor: {e}")))?;
    let Descriptor::Tr(tr) = &parsed else {
        return Err(BitcoinError::Descriptor("not a taproot descriptor".into()));
    };
    let xkey = match tr.internal_key() {
        DescriptorPublicKey::XPub(x) => &x.xkey,
        DescriptorPublicKey::MultiXPub(x) => &x.xkey,
        DescriptorPublicKey::Single(_) => return Ok(None),
    };
    let mut lifted = [0x02; 33];
    lifted[1..].copy_from_slice(group);
    if xkey.depth != 0 || xkey.public_key.serialize() != lifted {
        return Err(BitcoinError::Descriptor(
            "the descriptor's xpub is not this group's key at depth 0".into(),
        ));
    }
    Ok(Some(xkey.chain_code.to_bytes()))
}

/// Whether `key`'s origin is one a signer maps back to the group: none, the
/// group's fingerprint alone, or the group's fingerprint at `86'/coin'/0'` for
/// `network`. These are the origins [`FrostWallet`] reads paths below, so a
/// wallet under any other origin would build PSBTs it cannot sign.
fn wallet_origin_is_signable(
    key: &DescriptorPublicKey,
    group_fingerprint: Fingerprint,
    network: Network,
) -> bool {
    let origin = match key {
        DescriptorPublicKey::XPub(x) => &x.origin,
        DescriptorPublicKey::MultiXPub(x) => &x.origin,
        DescriptorPublicKey::Single(_) => return false,
    };
    let Some((fingerprint, path)) = origin else {
        return true;
    };
    if *fingerprint != group_fingerprint {
        return false;
    }
    let coin = coin_type(network);
    match path.as_ref() {
        [] => true,
        [ChildNumber::Hardened { index: 86 }, ChildNumber::Hardened { index: c }, ChildNumber::Hardened { index: 0 }] => {
            *c == coin
        }
        _ => false,
    }
}

fn group_fingerprint(group: &[u8; 32]) -> Result<Fingerprint> {
    Fingerprint::from_str(&DescriptorExport::pubkey_fingerprint(group))
        .map_err(|e| BitcoinError::Descriptor(format!("group fingerprint: {e}")))
}

/// The chaincode of `descriptor` when it is a BIP-86 wallet of `group`: a ranged
/// key-only `tr(<group xpub>/0/*)` or `tr(<group xpub>/<0;1>/*)` under an
/// origin a signer maps back to the group, whose first address on each chain
/// is the group's under the xpub's chaincode.
/// `None` for any other descriptor.
pub fn bip86_wallet_chaincode(
    group: &[u8; 32],
    descriptor: &str,
    network: Network,
) -> Option<[u8; 32]> {
    let body = descriptor.split('#').next().unwrap_or(descriptor);
    let parsed: Descriptor<DescriptorPublicKey> = body.parse().ok()?;
    let Descriptor::Tr(tr) = &parsed else {
        return None;
    };
    if !parsed.has_wildcard()
        || tr.tap_tree().is_some()
        || !wallet_origin_is_signable(tr.internal_key(), group_fingerprint(group).ok()?, network)
    {
        return None;
    }
    let chaincode = descriptor_chaincode(group, body).ok()??;
    // A multipath `<0;1>` descriptor names the receive then the change chain,
    // so each of its single-path descriptors must start on its own chain.
    let chains: &[u32] = if parsed.is_multipath() { &[0, 1] } else { &[0] };
    if !crate::descriptor::multipath_has_two_branches(&parsed) {
        return None;
    }
    let singles = parsed.into_single_descriptors().ok()?;
    if singles.len() != chains.len() {
        return None;
    }
    for (single, chain) in singles.iter().zip(chains) {
        let key = taproot::internal_key(group, &chaincode, &[*chain, 0]).ok()?;
        let first = TaprootTweak::default().script_pubkey(&key).ok()?;
        let address = single.at_derivation_index(0).ok()?.address(network).ok()?;
        if address.script_pubkey() != first {
            return None;
        }
    }
    Some(chaincode)
}

/// The chaincodes of `group`'s wallet chains over its stored descriptor
/// `versions`: the chaincode of each BIP-86 version, on whatever network it is
/// stored for (a chaincode and the outputs under it do not depend on the
/// network), then `own`, the chaincode stored with the group's shares. The
/// legacy chaincode is added only when no version is BIP-86 and the shares
/// carry none, so a group born with its own chaincode never falls back to the
/// legacy chain. Versions of other groups are ignored. A version whose network
/// does not parse is skipped with a warning, and when it leaves no BIP-86
/// version the chains are unavailable rather than a fallback, since the
/// skipped version could have been on another chain.
pub fn group_wallet_chaincodes(
    group: &[u8; 32],
    versions: &[keep_core::wallet::WalletDescriptor],
    own: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<[u8; 32]>>> {
    let mut chaincodes = Zeroizing::new(Vec::new());
    let mut skipped = 0usize;
    for d in versions.iter().filter(|d| &d.group_pubkey == group) {
        let Ok(network) = crate::parse_network(&d.network) else {
            tracing::warn!(
                version = d.version,
                "Skipping a stored wallet descriptor version whose network does not parse"
            );
            skipped += 1;
            continue;
        };
        if let Some(chaincode) =
            bip86_wallet_chaincode(group, &d.external_descriptor, network).map(Zeroizing::new)
        {
            if !chaincodes.contains(&*chaincode) {
                chaincodes.push(*chaincode);
            }
        }
    }
    if chaincodes.is_empty() && skipped > 0 {
        return Err(BitcoinError::Descriptor(format!(
            "the group's wallet chains are unavailable: {skipped} stored version(s) \
             name a network that does not parse and none of the rest is a BIP-86 wallet"
        )));
    }
    match own {
        Some(own) if !chaincodes.contains(own) => chaincodes.push(*own),
        Some(_) => {}
        None if chaincodes.is_empty() => {
            chaincodes.push(keep_core::frost_bip32::legacy_chaincode(group))
        }
        None => {}
    }
    Ok(chaincodes)
}

/// A FROST group's taproot wallet. It spends the group's BIP-86 outputs (one per
/// path below the group key) on each chaincode it holds, and the outputs of every
/// stored descriptor version, but recognizes change only for the latest version:
/// a replaced version was often replaced because its recovery tree is no longer
/// trusted, so paying it counts as money leaving.
pub struct FrostWallet {
    group: [u8; 32],
    network: Network,
    fingerprint: Fingerprint,
    /// The chaincodes whose BIP-86 outputs are spent, the one given to
    /// [`Self::new`] first. Every chain shares the depth-0 fingerprint, so only
    /// the derived script tells them apart. At most [`MAX_WALLET_ORIGINS`], so
    /// the derivations one input or output costs stay under the same bound as
    /// its origins.
    chains: Vec<[u8; 32]>,
    /// The BIP-86 coin types other than the wallet network's that a chain's
    /// full origins are read with, one per chain a version stored for another
    /// network is on.
    other_coins: Vec<([u8; 32], u32)>,
    /// The `tr(<group>[, <tree>])` outputs of every version: each spent with its
    /// tree's root.
    singles: Vec<(ScriptBuf, Option<[u8; 32]>)>,
    /// The latest version's chain when it is a BIP-86 wallet: its change chain
    /// is change.
    change_chain: Option<[u8; 32]>,
    /// The latest version's single output, which is its change.
    single_change: Option<ScriptBuf>,
}

fn keep_error(e: keep_core::error::KeepError) -> BitcoinError {
    BitcoinError::Signing(e.to_string())
}

impl FrostWallet {
    /// The wallet whose latest external descriptor is `latest`, which must be the
    /// group's (its first address is the group's, or its internal key is the
    /// group key). Change is recognized for this version only. The BIP-86
    /// outputs under `chaincode` are spent whatever `latest` is, and a BIP-86
    /// `latest` must be on `chaincode`.
    pub fn new(
        group: [u8; 32],
        chaincode: [u8; 32],
        latest: &str,
        network: Network,
    ) -> Result<Self> {
        let fingerprint = group_fingerprint(&group)?;
        let mut wallet = Self {
            group,
            network,
            fingerprint,
            chains: vec![chaincode],
            other_coins: Vec::new(),
            singles: Vec::new(),
            change_chain: None,
            single_change: None,
        };
        wallet.add(latest, true)?;
        Ok(wallet)
    }

    /// Also spend the outputs of an older stored version, which must be the
    /// group's too; outputs paying it are not change. A BIP-86 version on
    /// another chaincode adds that chain.
    pub fn add_older(&mut self, external_descriptor: &str) -> Result<()> {
        self.add(external_descriptor, false)
    }

    /// Also spend the group's BIP-86 outputs under `chaincode`, a chain one of
    /// its versions stored for `network` is on, reading that chain's full
    /// origins with `network`'s coin type as well as the wallet's.
    pub fn add_chain(&mut self, chaincode: [u8; 32], network: Network) -> Result<()> {
        let coin = coin_type(network);
        if coin != coin_type(self.network) && !self.other_coins.contains(&(chaincode, coin)) {
            self.other_coins.push((chaincode, coin));
        }
        if !self.chains.contains(&chaincode) {
            if self.chains.len() >= MAX_WALLET_ORIGINS {
                return Err(BitcoinError::Descriptor(format!(
                    "the group's descriptors name more than {MAX_WALLET_ORIGINS} chaincodes"
                )));
            }
            self.chains.push(chaincode);
        }
        Ok(())
    }

    fn add(&mut self, external_descriptor: &str, latest: bool) -> Result<()> {
        let body = external_descriptor
            .split('#')
            .next()
            .unwrap_or(external_descriptor);
        let parsed: Descriptor<DescriptorPublicKey> = body
            .parse()
            .map_err(|e| BitcoinError::Descriptor(format!("invalid descriptor: {e}")))?;
        let Descriptor::Tr(tr) = &parsed else {
            return Err(BitcoinError::Descriptor("not a taproot descriptor".into()));
        };
        if parsed.has_wildcard() {
            if tr.tap_tree().is_some() {
                return Err(BitcoinError::Descriptor(
                    "a ranged descriptor with a script tree is not a keep FROST wallet".into(),
                ));
            }
            let chaincode = descriptor_chaincode(&self.group, body)?.ok_or_else(|| {
                BitcoinError::Descriptor("a ranged descriptor without an xpub".into())
            })?;
            if !wallet_origin_is_signable(tr.internal_key(), self.fingerprint, self.network) {
                return Err(BitcoinError::Descriptor(
                    "the descriptor's key origin is not the group's, at no path or 86'/coin'/0'"
                        .into(),
                ));
            }
            if latest && chaincode != self.chains[0] {
                return Err(BitcoinError::Descriptor(
                    "the descriptor's chaincode is not the wallet's".into(),
                ));
            }
            // A multipath `<0;1>` descriptor has no single address, so each of
            // its branches is checked against its own chain.
            let ours = if parsed.is_multipath() {
                bip86_wallet_chaincode(&self.group, body, self.network) == Some(chaincode)
            } else {
                descriptor_address_at_index(external_descriptor, self.network, 0)?.script_pubkey()
                    == self.bip86_script(&chaincode, &[0, 0])?
            };
            if !ours {
                return Err(BitcoinError::Descriptor(
                    "the descriptor is not this group's wallet".into(),
                ));
            }
            if !self.chains.contains(&chaincode) {
                if self.chains.len() >= MAX_WALLET_ORIGINS {
                    return Err(BitcoinError::Descriptor(format!(
                        "the group's descriptors name more than {MAX_WALLET_ORIGINS} chaincodes"
                    )));
                }
                self.chains.push(chaincode);
            }
            if latest {
                self.change_chain = Some(chaincode);
            }
        } else {
            let definite = parsed
                .at_derivation_index(0)
                .map_err(|e| BitcoinError::Descriptor(format!("definite descriptor: {e}")))?;
            let Descriptor::Tr(tr) = &definite else {
                return Err(BitcoinError::Descriptor("not a taproot descriptor".into()));
            };
            let info = tr.spend_info();
            if info.internal_key().serialize() != self.group {
                return Err(BitcoinError::Descriptor(
                    "the descriptor's internal key is not the group key".into(),
                ));
            }
            let script_pubkey = definite.script_pubkey();
            if latest {
                self.single_change = Some(script_pubkey.clone());
            }
            self.singles.push((
                script_pubkey,
                info.merkle_root().map(|root| root.to_byte_array()),
            ));
        }
        Ok(())
    }

    /// The BIP-86 output at `path` below the group key under `chaincode`.
    fn bip86_script(&self, chaincode: &[u8; 32], path: &[u32]) -> Result<ScriptBuf> {
        TaprootTweak::default()
            .script_pubkey(
                &taproot::internal_key(&self.group, chaincode, path).map_err(keep_error)?,
            )
            .map_err(keep_error)
    }

    /// The path below the group key an origin names, if it has the wallet's
    /// shape: `86'/coin'/0'/{0,1}/i`, or `{0,1}/i` below a bare origin.
    fn group_path(&self, path: &DerivationPath) -> Option<Vec<u32>> {
        self.group_path_and_coin(path).map(|(path, _)| path)
    }

    /// [`Self::group_path`], with the coin type a full origin names. A full
    /// origin is read with the wallet network's coin type, or another one a
    /// chain was added for.
    fn group_path_and_coin(&self, path: &DerivationPath) -> Option<(Vec<u32>, Option<u32>)> {
        let own = coin_type(self.network);
        let (tail, coin) = match path.as_ref() {
            [ChildNumber::Hardened { index: 86 }, ChildNumber::Hardened { index: c }, ChildNumber::Hardened { index: 0 }, tail @ ..]
                if *c == own || self.other_coins.iter().any(|(_, other)| other == c) =>
            {
                (tail, Some(*c))
            }
            tail => (tail, None),
        };
        match tail {
            [ChildNumber::Normal {
                index: chain @ (0 | 1),
            }, ChildNumber::Normal { index }] => Some((vec![*chain, *index], coin)),
            _ => None,
        }
    }

    /// Whether a full origin naming `coin` can name an output on `chaincode`.
    fn chain_reads_coin(&self, chaincode: &[u8; 32], coin: Option<u32>) -> bool {
        coin.is_none_or(|c| {
            c == coin_type(self.network) || self.other_coins.contains(&(*chaincode, c))
        })
    }

    /// The BIP-86 path below the group key, and its chaincode, an origin set
    /// names whose output is `spent`, if any: the origins only name paths to
    /// try, and the chain is the one whose script at that path is `spent`.
    fn bip86_path(
        &self,
        origins: &TapKeyOrigins,
        spent: &ScriptBuf,
        change_only: bool,
    ) -> Result<Option<(Vec<u32>, [u8; 32])>> {
        if !spent.is_p2tr() {
            return Ok(None);
        }
        let chains = if change_only {
            self.change_chain.as_slice()
        } else {
            self.chains.as_slice()
        };
        // Each origin naming the group on a path read here costs a tweak
        // below, and the one whose key is the output's a derivation per
        // chain; a key-path output has one key.
        let read = |path: &DerivationPath| {
            self.group_path(path).is_some_and(|p| {
                !change_only || matches!(p.as_slice(), [1, i] if *i < CHANGE_INDEX_LIMIT)
            })
        };
        let named = origins
            .values()
            .filter(|(leaves, (fp, path))| {
                leaves.is_empty() && *fp == self.fingerprint && read(path)
            })
            .count();
        if named > MAX_WALLET_ORIGINS {
            return Err(BitcoinError::InvalidPsbt(format!(
                "an input or output names this group's keys {named} times; at most {MAX_WALLET_ORIGINS} are read"
            )));
        }
        for (key, (leaves, (fp, path))) in origins {
            if !leaves.is_empty() || *fp != self.fingerprint || !read(path) {
                continue;
            }
            let Some((group_path, coin)) = self.group_path_and_coin(path) else {
                continue;
            };
            // A forged origin is dropped after one tweak; only the origin
            // whose key makes the output is derived, to prove the path.
            let named_output = TaprootTweak::default()
                .script_pubkey(&key.serialize())
                .map_err(keep_error)?;
            if named_output != *spent {
                continue;
            }
            for chaincode in chains {
                if self.chain_reads_coin(chaincode, coin)
                    && self.bip86_script(chaincode, &group_path)? == *spent
                {
                    return Ok(Some((group_path, *chaincode)));
                }
            }
        }
        Ok(None)
    }

    /// How the group spends input `input`, if it is one of the group's outputs:
    /// the spent scriptPubKey decides.
    fn spend_of(&self, input: &Input, spent: &ScriptBuf) -> Result<Option<GroupSpend>> {
        for (script_pubkey, merkle_root) in &self.singles {
            let root_matches = input
                .tap_merkle_root
                .is_none_or(|r| Some(r.to_byte_array()) == *merkle_root);
            if spent == script_pubkey && root_matches {
                return Ok(Some((
                    Vec::new(),
                    self.chains[0],
                    TaprootTweak::new(*merkle_root),
                )));
            }
        }
        if input.tap_merkle_root.is_some() {
            return Ok(None);
        }
        Ok(self
            .bip86_path(&input.tap_key_origins, spent, false)?
            .map(|(path, chaincode)| (path, chaincode, TaprootTweak::default())))
    }

    /// Whether `output` pays the latest version's change: one of the first change
    /// addresses of the BIP-86 wallet on the latest version's chain, which a
    /// watch-only wallet looks at, or a recovery wallet's output. Origins only
    /// name the index to check.
    fn is_change(&self, output: &Output, script_pubkey: &ScriptBuf) -> bool {
        self.single_change.as_ref() == Some(script_pubkey)
            || (self.change_chain.is_some()
                && self
                    .bip86_path(&output.tap_key_origins, script_pubkey, true)
                    .is_ok_and(|path| path.is_some()))
    }

    /// Refuse a PSBT whose origins naming the group on a path that would be
    /// derived (a wallet path on an input, a change path on an output), over
    /// all its inputs and outputs, are more than [`MAX_PSBT_WALLET_ORIGINS`].
    fn check_group_origins(&self, psbt: &Psbt) -> Result<()> {
        let named = |origins: &TapKeyOrigins, change: bool| {
            origins
                .values()
                .filter(|(leaves, (fp, path))| {
                    leaves.is_empty()
                        && *fp == self.fingerprint
                        && self.group_path(path).is_some_and(|p| {
                            !change || matches!(p.as_slice(), [1, i] if *i < CHANGE_INDEX_LIMIT)
                        })
                })
                .count()
        };
        let named = psbt
            .inputs
            .iter()
            .map(|i| named(&i.tap_key_origins, false))
            .chain(psbt.outputs.iter().map(|o| named(&o.tap_key_origins, true)))
            .sum::<usize>();
        if named > MAX_PSBT_WALLET_ORIGINS {
            return Err(BitcoinError::InvalidPsbt(format!(
                "the PSBT names this group's keys {named} times; at most {MAX_PSBT_WALLET_ORIGINS} are read"
            )));
        }
        Ok(())
    }

    /// The key origins a PSBT input spending `script_pubkey` needs for
    /// [`Self::analyze`] to sign it: one naming its path when it is among the
    /// first `limit` receive or change outputs of a chain, none when it is a
    /// version's single output, and `None` when it is not the group's.
    pub fn origins_for(
        &self,
        script_pubkey: &ScriptBuf,
        limit: u32,
    ) -> Result<Option<TapKeyOrigins>> {
        if self.singles.iter().any(|(s, _)| s == script_pubkey) {
            return Ok(Some(TapKeyOrigins::new()));
        }
        if !script_pubkey.is_p2tr() {
            return Ok(None);
        }
        for index in 0..limit {
            for chain in [0, 1] {
                let path = [chain, index];
                for chaincode in &self.chains {
                    if self.bip86_script(chaincode, &path)? != *script_pubkey {
                        continue;
                    }
                    let key =
                        taproot::internal_key(&self.group, chaincode, &path).map_err(keep_error)?;
                    let key = bitcoin::XOnlyPublicKey::from_slice(&key)
                        .map_err(|e| BitcoinError::Signing(e.to_string()))?;
                    let origin = DerivationPath::from(vec![
                        ChildNumber::Normal { index: chain },
                        ChildNumber::Normal { index },
                    ]);
                    return Ok(Some(
                        [(key, (Vec::new(), (self.fingerprint, origin)))].into(),
                    ));
                }
            }
        }
        Ok(None)
    }

    /// What the PSBT spends and pays, and the inputs the group signs. Every
    /// input needs its UTXO (BIP-341 sighashes commit to all of them), and the
    /// group's inputs may only ask for SIGHASH_DEFAULT or ALL.
    pub fn analyze(&self, psbt: &Psbt) -> Result<(PsbtAnalysis, Vec<KeyPathSpend>)> {
        self.check_group_origins(psbt)?;
        let mut input_sats = Vec::with_capacity(psbt.inputs.len());
        let mut total_input_sats = 0u64;
        let mut spends = Vec::new();
        for (i, input) in psbt.inputs.iter().enumerate() {
            let utxo = input
                .witness_utxo
                .as_ref()
                .ok_or(BitcoinError::MissingWitnessUtxo(i))?;
            total_input_sats = total_input_sats
                .checked_add(utxo.value.to_sat())
                .ok_or_else(|| BitcoinError::InvalidPsbt("input value overflow".into()))?;
            input_sats.push(utxo.value.to_sat());
            if let Some((path, chaincode, tweak)) = self.spend_of(input, &utxo.script_pubkey)? {
                spends.push(KeyPathSpend {
                    input: i,
                    path,
                    chaincode,
                    tweak,
                    script_pubkey: utxo.script_pubkey.clone(),
                    sighash_type: requested_sighash_type(psbt, i)?,
                });
            }
        }

        let mut outputs = Vec::with_capacity(psbt.unsigned_tx.output.len());
        let mut total_output_sats = 0u64;
        for (i, txout) in psbt.unsigned_tx.output.iter().enumerate() {
            total_output_sats = total_output_sats
                .checked_add(txout.value.to_sat())
                .ok_or_else(|| BitcoinError::InvalidPsbt("output value overflow".into()))?;
            let is_change = psbt
                .outputs
                .get(i)
                .is_some_and(|o| self.is_change(o, &txout.script_pubkey));
            outputs.push(OutputInfo {
                index: i,
                address: Address::from_script(&txout.script_pubkey, self.network)
                    .ok()
                    .map(|a| a.to_string()),
                amount_sats: txout.value.to_sat(),
                is_change,
            });
        }
        let fee_sats = total_input_sats
            .checked_sub(total_output_sats)
            .ok_or_else(|| BitcoinError::InvalidPsbt("outputs exceed inputs".into()))?;

        let analysis = PsbtAnalysis {
            num_inputs: psbt.inputs.len(),
            num_outputs: psbt.unsigned_tx.output.len(),
            total_input_sats,
            total_output_sats,
            fee_sats,
            input_sats,
            outputs,
            signable_inputs: spends.iter().map(|s| s.input).collect(),
            network: self.network,
        };
        Ok((analysis, spends))
    }
}

/// The key-spend sighash of each spend, over every input's UTXO.
pub fn sighashes(psbt: &Psbt, spends: &[KeyPathSpend]) -> Result<Vec<[u8; 32]>> {
    let prevouts: Vec<TxOut> = psbt
        .inputs
        .iter()
        .enumerate()
        .map(|(i, input)| {
            input
                .witness_utxo
                .clone()
                .ok_or(BitcoinError::MissingWitnessUtxo(i))
        })
        .collect::<Result<_>>()?;
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    spends
        .iter()
        .map(|s| {
            cache
                .taproot_key_spend_signature_hash(
                    s.input,
                    &Prevouts::All(&prevouts),
                    s.sighash_type,
                )
                .map(|h| h.to_byte_array())
                .map_err(|e| BitcoinError::Sighash(e.to_string()))
        })
        .collect()
}

/// Write each spend's signature, after checking every one against the output
/// key it spends, so a bad signature leaves the PSBT untouched.
pub fn apply_signatures(
    psbt: &mut Psbt,
    spends: &[KeyPathSpend],
    sighashes: &[[u8; 32]],
    signatures: &[[u8; 64]],
) -> Result<()> {
    if spends.len() != sighashes.len() || spends.len() != signatures.len() {
        return Err(BitcoinError::Signing(
            "one sighash and one signature per spend".into(),
        ));
    }
    let mut checked = Vec::with_capacity(spends.len());
    for ((spend, sighash), signature) in spends.iter().zip(sighashes).zip(signatures) {
        taproot::verify_key_path_signature(signature, sighash, &spend.script_pubkey)
            .map_err(keep_error)?;
        let signature = bitcoin::secp256k1::schnorr::Signature::from_slice(signature)
            .map_err(|e| BitcoinError::Signing(e.to_string()))?;
        checked.push((spend.input, signature, spend.sighash_type));
    }
    for (input, signature, sighash_type) in checked {
        psbt.inputs[input].tap_key_sig = Some(TaprootSignature {
            signature,
            sighash_type,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::psbt::PsbtSighashType;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, Txid, Witness, XOnlyPublicKey};
    use keep_core::frost::taproot::sign_key_path_spend_with_local_shares;
    use keep_core::frost::{SharePackage, ThresholdConfig, TrustedDealer};
    use keep_core::frost_bip32::legacy_chaincode;
    use keep_core::wallet::WalletDescriptor;

    const NET: Network = Network::Regtest;

    fn new_group() -> (Vec<SharePackage>, [u8; 32]) {
        let (shares, _) = TrustedDealer::new(ThresholdConfig::two_of_three())
            .generate("frost-psbt-test")
            .unwrap();
        let group = taproot::x_only(shares[0].pubkey_package().unwrap().verifying_key()).unwrap();
        (shares, group)
    }

    fn bip86(group: &[u8; 32]) -> FrostWallet {
        let desc = DescriptorExport::from_frost_wallet(group, &legacy_chaincode(group), None, NET)
            .unwrap();
        FrostWallet::new(
            *group,
            legacy_chaincode(group),
            desc.external_descriptor(),
            NET,
        )
        .unwrap()
    }

    fn fp(group: &[u8; 32]) -> Fingerprint {
        Fingerprint::from_str(&DescriptorExport::pubkey_fingerprint(group)).unwrap()
    }

    fn child(group: &[u8; 32], path: &[u32]) -> ([u8; 32], ScriptBuf) {
        let internal = taproot::internal_key(group, &legacy_chaincode(group), path).unwrap();
        (
            internal,
            TaprootTweak::default().script_pubkey(&internal).unwrap(),
        )
    }

    /// A key origin entry: the key, its leaf hashes and its source.
    type Origin = (
        XOnlyPublicKey,
        (
            Vec<bitcoin::taproot::TapLeafHash>,
            (Fingerprint, DerivationPath),
        ),
    );

    fn origin(group: &[u8; 32], key: [u8; 32], path: &str) -> Origin {
        (
            XOnlyPublicKey::from_slice(&key).unwrap(),
            (vec![], (fp(group), DerivationPath::from_str(path).unwrap())),
        )
    }

    fn foreign() -> ScriptBuf {
        let (k, _) = bitcoin::secp256k1::Keypair::from_seckey_slice(
            &bitcoin::secp256k1::Secp256k1::new(),
            &[9u8; 32],
        )
        .unwrap()
        .x_only_public_key();
        ScriptBuf::new_p2tr(&bitcoin::secp256k1::Secp256k1::new(), k, None)
    }

    /// A PSBT spending `inputs` (100 000 sats each) to a foreign 30 000 sat
    /// output and `change` (a scriptPubKey with its origin, 69 000 sats).
    fn psbt(inputs: Vec<(ScriptBuf, Option<Origin>)>, change: Option<(ScriptBuf, Origin)>) -> Psbt {
        let mut output = vec![TxOut {
            value: Amount::from_sat(30_000),
            script_pubkey: foreign(),
        }];
        if let Some((spk, _)) = &change {
            output.push(TxOut {
                value: Amount::from_sat(69_000),
                script_pubkey: spk.clone(),
            });
        }
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: (0..inputs.len() as u32)
                .map(|vout| TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), vout),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        for (i, (spk, origin)) in inputs.into_iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: spk,
            });
            if let Some((k, o)) = origin {
                psbt.inputs[i].tap_internal_key = Some(k);
                psbt.inputs[i].tap_key_origins.insert(k, o);
            }
        }
        if let Some((_, (k, o))) = change {
            psbt.outputs[1].tap_key_origins.insert(k, o);
        }
        psbt
    }

    fn sign_all(shares: &[SharePackage], psbt: &mut Psbt, spends: &[KeyPathSpend]) {
        let sighashes = sighashes(psbt, spends).unwrap();
        let sigs: Vec<[u8; 64]> = spends
            .iter()
            .zip(&sighashes)
            .map(|(s, h)| {
                sign_key_path_spend_with_local_shares(
                    &shares[..2],
                    h,
                    &s.chaincode,
                    &s.path,
                    s.tweak,
                    &s.script_pubkey,
                )
                .unwrap()
            })
            .collect();
        apply_signatures(psbt, spends, &sighashes, &sigs).unwrap();
    }

    #[test]
    fn the_groups_bip86_inputs_are_found_and_signed_and_change_is_recognized() {
        let (shares, group) = new_group();
        let wallet = bip86(&group);
        let (k0, s0) = child(&group, &[0, 3]);
        let (k1, s1) = child(&group, &[1, 7]);
        let (kc, sc) = child(&group, &[1, 8]);
        let mut psbt = psbt(
            vec![
                (s0.clone(), Some(origin(&group, k0, "86'/1'/0'/0/3"))),
                (foreign(), None),
                (s1.clone(), Some(origin(&group, k1, "86'/1'/0'/1/7"))),
            ],
            Some((sc, origin(&group, kc, "86'/1'/0'/1/8"))),
        );
        let (analysis, spends) = wallet.analyze(&psbt).unwrap();
        assert_eq!(analysis.signable_inputs, vec![0, 2]);
        assert_eq!(spends[0].path, vec![0, 3]);
        assert_eq!(spends[1].path, vec![1, 7]);
        assert!(!analysis.outputs[0].is_change && analysis.outputs[1].is_change);
        assert_eq!(analysis.fee_sats, 300_000 - 99_000);
        assert_eq!(analysis.leaving_wallet_sats(), 30_000 + 201_000);

        sign_all(&shares, &mut psbt, &spends);
        assert!(psbt.inputs[0].tap_key_sig.is_some() && psbt.inputs[2].tap_key_sig.is_some());
        assert!(psbt.inputs[1].tap_key_sig.is_none());
    }

    #[test]
    fn origins_only_name_a_path_the_spent_script_decides() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        let (k3, s3) = child(&group, &[0, 3]);
        let (k4, _) = child(&group, &[0, 4]);
        let mut other_fp = origin(&group, k3, "86'/1'/0'/0/3");
        other_fp.1 .1 .0 = Fingerprint::from([1, 2, 3, 4]);
        let mut leaf = origin(&group, k3, "86'/1'/0'/0/3");
        leaf.1 .0 = vec![bitcoin::taproot::TapLeafHash::all_zeros()];
        for (label, spk, o) in [
            (
                "origin for another index",
                s3.clone(),
                origin(&group, k4, "86'/1'/0'/0/4"),
            ),
            (
                "key and path disagree",
                s3.clone(),
                origin(&group, k3, "86'/1'/0'/0/4"),
            ),
            (
                "mainnet coin type",
                s3.clone(),
                origin(&group, k3, "86'/0'/0'/0/3"),
            ),
            (
                "a third chain, even with its real key and script",
                child(&group, &[2, 3]).1,
                origin(&group, child(&group, &[2, 3]).0, "86'/1'/0'/2/3"),
            ),
            (
                "hardened index",
                s3.clone(),
                origin(&group, k3, "86'/1'/0'/0/3'"),
            ),
            (
                "another account",
                s3.clone(),
                origin(&group, k3, "86'/1'/1'/0/3"),
            ),
            ("another fingerprint", s3.clone(), other_fp.clone()),
            ("script-path origin", s3.clone(), leaf.clone()),
            (
                "foreign output",
                foreign(),
                origin(&group, k3, "86'/1'/0'/0/3"),
            ),
        ] {
            let (analysis, _) = wallet.analyze(&psbt(vec![(spk, Some(o))], None)).unwrap();
            assert!(analysis.signable_inputs.is_empty(), "{label}");
        }
        let mut with_root = psbt(vec![(s3, Some(origin(&group, k3, "86'/1'/0'/0/3")))], None);
        with_root.inputs[0].tap_merkle_root = Some(bitcoin::taproot::TapNodeHash::all_zeros());
        assert!(wallet
            .analyze(&with_root)
            .unwrap()
            .0
            .signable_inputs
            .is_empty());
    }

    #[test]
    fn change_is_the_wallets_first_change_addresses_only() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        let (k0, s0) = child(&group, &[0, 3]);
        let input = (s0, Some(origin(&group, k0, "86'/1'/0'/0/3")));
        for (path, origin_path, change) in [
            ([1u32, 999], "86'/1'/0'/1/999", true),
            ([1, 1000], "86'/1'/0'/1/1000", false),
            ([0, 5], "86'/1'/0'/0/5", false),
            ([1, 5], "86'/1'/0'/1/6", false),
        ] {
            let (k, s) = child(&group, &path);
            let (analysis, _) = wallet
                .analyze(&psbt(
                    vec![input.clone()],
                    Some((s, origin(&group, k, origin_path))),
                ))
                .unwrap();
            assert_eq!(analysis.outputs[1].is_change, change, "{origin_path}");
        }
        let (k, _) = child(&group, &[1, 5]);
        let (analysis, _) = wallet
            .analyze(&psbt(
                vec![input],
                Some((foreign(), origin(&group, k, "86'/1'/0'/1/5"))),
            ))
            .unwrap();
        assert!(
            !analysis.outputs[1].is_change,
            "an origin on a foreign output"
        );
    }

    #[test]
    fn missing_utxos_and_narrow_sighashes_are_refused() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        let (k0, s0) = child(&group, &[0, 3]);
        let mut p = psbt(
            vec![
                (s0, Some(origin(&group, k0, "86'/1'/0'/0/3"))),
                (foreign(), None),
            ],
            None,
        );
        let mut missing = p.clone();
        missing.inputs[1].witness_utxo = None;
        assert!(matches!(
            wallet.analyze(&missing),
            Err(BitcoinError::MissingWitnessUtxo(1))
        ));
        p.inputs[0].sighash_type = Some(PsbtSighashType::from(TapSighashType::All));
        assert_eq!(
            wallet.analyze(&p).unwrap().1[0].sighash_type,
            TapSighashType::All
        );
        for narrow in [TapSighashType::None, TapSighashType::SinglePlusAnyoneCanPay] {
            p.inputs[0].sighash_type = Some(PsbtSighashType::from(narrow));
            assert!(wallet.analyze(&p).is_err(), "{narrow:?}");
        }
        p.inputs[1].sighash_type = Some(PsbtSighashType::from(TapSighashType::None));
        p.inputs[0].sighash_type = None;
        assert!(
            wallet.analyze(&p).is_ok(),
            "a foreign input's sighash is not ours to judge"
        );
    }

    #[test]
    fn a_bad_signature_leaves_the_psbt_untouched() {
        let (shares, group) = new_group();
        let wallet = bip86(&group);
        let (k0, s0) = child(&group, &[0, 3]);
        let (k1, s1) = child(&group, &[0, 4]);
        let mut p = psbt(
            vec![
                (s0, Some(origin(&group, k0, "86'/1'/0'/0/3"))),
                (s1, Some(origin(&group, k1, "86'/1'/0'/0/4"))),
            ],
            None,
        );
        let (_, spends) = wallet.analyze(&p).unwrap();
        let hashes = sighashes(&p, &spends).unwrap();
        let good = sign_key_path_spend_with_local_shares(
            &shares[..2],
            &hashes[0],
            &legacy_chaincode(shares[0].group_pubkey()),
            &spends[0].path,
            spends[0].tweak,
            &spends[0].script_pubkey,
        )
        .unwrap();
        assert!(apply_signatures(&mut p, &spends, &hashes, &[good, good]).is_err());
        assert!(p.inputs.iter().all(|i| i.tap_key_sig.is_none()));
    }

    #[test]
    fn a_recovery_wallet_is_spent_on_its_key_path_with_the_trees_root() {
        let (shares, group) = new_group();
        let recovery_key = hex::encode(&foreign().as_bytes()[2..34]);
        let descriptor = format!("tr({},pk({recovery_key}))", hex::encode(group));
        let wallet = FrostWallet::new(group, legacy_chaincode(&group), &descriptor, NET).unwrap();
        let (script_pubkey, merkle_root) = &wallet.singles[0];
        assert!(merkle_root.is_some());
        let mut p = psbt(
            vec![(script_pubkey.clone(), None)],
            Some((
                script_pubkey.clone(),
                origin(&group, group, "86'/1'/0'/1/0"),
            )),
        );
        let (analysis, spends) = wallet.analyze(&p).unwrap();
        assert_eq!(spends[0].path, Vec::<u32>::new());
        assert_eq!(spends[0].tweak, TaprootTweak::new(*merkle_root));
        assert!(analysis.outputs[1].is_change);
        sign_all(&shares, &mut p, &spends);

        let mut wrong_root = p.clone();
        wrong_root.inputs[0].tap_merkle_root = Some(bitcoin::taproot::TapNodeHash::all_zeros());
        assert!(wallet.analyze(&wrong_root).unwrap().1.is_empty());
    }

    #[test]
    fn a_descriptor_that_is_not_the_groups_is_refused() {
        let (_, group) = new_group();
        let (_, other) = new_group();
        let theirs =
            DescriptorExport::from_frost_wallet(&other, &legacy_chaincode(&other), None, NET)
                .unwrap();
        assert!(FrostWallet::new(
            group,
            legacy_chaincode(&group),
            theirs.external_descriptor(),
            NET
        )
        .is_err());
        let key = hex::encode(&foreign().as_bytes()[2..34]);
        assert!(
            FrostWallet::new(group, legacy_chaincode(&group), &format!("tr({key})"), NET).is_err()
        );
        assert!(FrostWallet::new(
            group,
            legacy_chaincode(&group),
            "wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)",
            NET,
        )
        .is_err());
        let mut ours = bip86(&group);
        assert!(
            ours.add_older(theirs.external_descriptor()).is_err(),
            "every stored version must be the group's"
        );
    }

    #[test]
    fn a_multipath_version_is_the_groups_wallet() {
        let (_, group) = new_group();
        let (_, other) = new_group();
        let chaincode = [7u8; 32];
        let multipath = |group: &[u8; 32]| {
            DescriptorExport::from_frost_wallet(group, &chaincode, None, NET)
                .unwrap()
                .external_descriptor()
                .split('#')
                .next()
                .unwrap()
                .replace("/0/*", "/<0;1>/*")
        };
        let ours = multipath(&group);
        assert!(ours.contains("/<0;1>/*"), "{ours}");
        let mut wallet = FrostWallet::new(group, chaincode, &ours, NET).unwrap();
        assert_eq!(wallet.change_chain, Some(chaincode));
        wallet.add_older(&ours).unwrap();
        let single = DescriptorExport::from_frost_wallet(&group, &chaincode, None, NET).unwrap();
        FrostWallet::new(group, chaincode, single.external_descriptor(), NET).unwrap();

        assert!(FrostWallet::new(group, chaincode, &multipath(&other), NET).is_err());
        assert!(wallet.add_older(&multipath(&other)).is_err());
        assert!(FrostWallet::new(group, chaincode, &ours.replace("<0;1>", "<1;0>"), NET).is_err());
    }

    /// A multipath key names exactly the receive and change chains, so one
    /// with more branches is refused before it is expanded into a descriptor
    /// per branch, which grows with the square of the branch count.
    #[test]
    fn a_multipath_key_with_more_than_two_branches_is_refused_unexpanded() {
        let (_, group) = new_group();
        let chaincode = [7u8; 32];
        let single = DescriptorExport::from_frost_wallet(&group, &chaincode, None, NET).unwrap();
        let body = single.external_descriptor().split('#').next().unwrap();
        let branches = (0..20_000).map(|i| i.to_string()).collect::<Vec<_>>();
        let wide = body.replace("/0/*", &format!("/<{}>/*", branches.join(";")));
        let started = std::time::Instant::now();
        assert_eq!(bip86_wallet_chaincode(&group, &wide, NET), None);
        assert!(FrostWallet::new(group, chaincode, &wide, NET).is_err());
        assert!(crate::descriptor::change_script_at_index(&wide, NET, 0).is_err());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn the_wallet_derives_its_outputs_under_its_own_chaincode() {
        let (shares, group) = new_group();
        let chaincode = [7u8; 32];
        let legacy =
            DescriptorExport::from_frost_wallet(&group, &legacy_chaincode(&group), None, NET)
                .unwrap();
        assert!(FrostWallet::new(group, chaincode, legacy.external_descriptor(), NET).is_err());

        let desc = DescriptorExport::from_frost_wallet(&group, &chaincode, None, NET).unwrap();
        assert!(FrostWallet::new(
            group,
            legacy_chaincode(&group),
            desc.external_descriptor(),
            NET
        )
        .is_err());
        let wallet = FrostWallet::new(group, chaincode, desc.external_descriptor(), NET).unwrap();

        let key = taproot::internal_key(&group, &chaincode, &[0, 3]).unwrap();
        let spk = TaprootTweak::default().script_pubkey(&key).unwrap();
        let (_, legacy_spk) = child(&group, &[0, 3]);
        assert_ne!(spk, legacy_spk);
        let mut p = psbt(
            vec![
                (spk.clone(), Some(origin(&group, key, "86'/1'/0'/0/3"))),
                (
                    legacy_spk,
                    Some(origin(&group, child(&group, &[0, 3]).0, "86'/1'/0'/0/3")),
                ),
            ],
            None,
        );
        let (analysis, spends) = wallet.analyze(&p).unwrap();
        assert_eq!(analysis.signable_inputs, vec![0]);
        assert_eq!(spends[0].path, vec![0, 3]);
        assert_eq!(spends[0].script_pubkey, spk);
        assert_eq!(spends[0].chaincode, chaincode);

        let hashes = sighashes(&p, &spends).unwrap();
        let sig = sign_key_path_spend_with_local_shares(
            &shares[..2],
            &hashes[0],
            &chaincode,
            &spends[0].path,
            spends[0].tweak,
            &spends[0].script_pubkey,
        )
        .unwrap();
        apply_signatures(&mut p, &spends, &hashes, &[sig]).unwrap();
        assert!(p.inputs[0].tap_key_sig.is_some());
    }

    fn recovery_descriptor(group: &[u8; 32], recovery_seed: u8) -> String {
        let (key, _) = bitcoin::secp256k1::Keypair::from_seckey_slice(
            &bitcoin::secp256k1::Secp256k1::new(),
            &[recovery_seed; 32],
        )
        .unwrap()
        .x_only_public_key();
        format!(
            "tr({},pk({}))",
            hex::encode(group),
            hex::encode(key.serialize())
        )
    }

    /// Coins at an older version's outputs stay spendable, and so do the group's
    /// BIP-86 outputs whatever is stored; but only the latest version's outputs
    /// are change, so paying a replaced recovery tree counts as leaving.
    #[test]
    fn older_versions_are_spendable_but_only_the_latest_is_change() {
        let (shares, group) = new_group();
        let (old, new) = (
            recovery_descriptor(&group, 21),
            recovery_descriptor(&group, 22),
        );
        let mut wallet = FrostWallet::new(group, legacy_chaincode(&group), &new, NET).unwrap();
        wallet.add_older(&old).unwrap();
        let (new_spk, old_spk) = (wallet.singles[0].0.clone(), wallet.singles[1].0.clone());
        let (k0, s0) = child(&group, &[0, 3]);
        let (kc, sc) = child(&group, &[1, 4]);
        let mut p = psbt(
            vec![
                (s0, Some(origin(&group, k0, "86'/1'/0'/0/3"))),
                (old_spk.clone(), None),
                (new_spk.clone(), None),
            ],
            Some((old_spk.clone(), origin(&group, group, "86'/1'/0'/1/0"))),
        );
        let (analysis, spends) = wallet.analyze(&p).unwrap();
        assert_eq!(analysis.signable_inputs, vec![0, 1, 2]);
        assert_eq!(spends[1].tweak, TaprootTweak::new(wallet.singles[1].1));
        assert!(
            !analysis.outputs[1].is_change,
            "a replaced tree's output is not change"
        );
        sign_all(&shares, &mut p, &spends);

        let to_new = psbt(
            vec![(new_spk.clone(), None)],
            Some((new_spk, origin(&group, group, "86'/1'/0'/1/0"))),
        );
        assert!(wallet.analyze(&to_new).unwrap().0.outputs[1].is_change);
        let to_bip86_change = psbt(
            vec![(old_spk, None)],
            Some((sc, origin(&group, kc, "86'/1'/0'/1/4"))),
        );
        assert!(
            !wallet.analyze(&to_bip86_change).unwrap().0.outputs[1].is_change,
            "the BIP-86 chain is change only when it is the latest version"
        );
    }
    /// `n` distinct keys, each named by an origin of the group at `path`.
    fn forged(group: &[u8; 32], n: u32, path: &str) -> Vec<Origin> {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        (1..=n)
            .map(|i| {
                let mut sk = [1u8; 32];
                sk[28..].copy_from_slice(&i.to_be_bytes());
                let key = bitcoin::secp256k1::SecretKey::from_slice(&sk)
                    .unwrap()
                    .x_only_public_key(&secp)
                    .0;
                origin(group, key.serialize(), path)
            })
            .collect()
    }

    #[test]
    fn origins_naming_the_group_are_bounded_per_input_and_output() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        let (k0, s0) = child(&group, &[0, 3]);
        let (kc, sc) = child(&group, &[1, 8]);
        let padded = |extra: u32| {
            let mut p = psbt(
                vec![(s0.clone(), Some(origin(&group, k0, "86'/1'/0'/0/3")))],
                Some((sc.clone(), origin(&group, kc, "86'/1'/0'/1/8"))),
            );
            for (k, o) in forged(&group, extra, "86'/1'/0'/0/9") {
                p.inputs[0].tap_key_origins.insert(k, o.clone());
            }
            for (k, o) in forged(&group, extra, "86'/1'/0'/1/9") {
                p.outputs[1].tap_key_origins.insert(k, o);
            }
            p
        };
        let (analysis, spends) = wallet
            .analyze(&padded(MAX_WALLET_ORIGINS as u32 - 1))
            .unwrap();
        assert_eq!(spends.len(), 1);
        assert!(analysis.outputs[1].is_change);
        // Past the limit an input is refused, and an output is not read as
        // change, so it counts as leaving the wallet.
        assert!(wallet.analyze(&padded(MAX_WALLET_ORIGINS as u32)).is_err());
        let mut p = padded(MAX_WALLET_ORIGINS as u32);
        p.inputs[0].tap_key_origins = [origin(&group, k0, "86'/1'/0'/0/3")].into();
        let (analysis, _) = wallet.analyze(&p).unwrap();
        assert!(!analysis.outputs[1].is_change);
        // Receive paths on an output are never read, so they do not count.
        let mut p = padded(0);
        for (k, o) in forged(&group, 32, "86'/1'/0'/0/9") {
            p.outputs[1].tap_key_origins.insert(k, o);
        }
        assert!(wallet.analyze(&p).unwrap().0.outputs[1].is_change);
        // Origins of other groups cost nothing and are not counted.
        let (_, other) = new_group();
        let mut p = padded(0);
        for (k, o) in forged(&other, 32, "86'/1'/0'/0/9") {
            p.inputs[0].tap_key_origins.insert(k, o);
        }
        assert_eq!(wallet.analyze(&p).unwrap().1.len(), 1);
    }

    #[test]
    fn origins_naming_the_group_are_bounded_across_the_whole_psbt() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        // Outputs each under their own limit, together over the PSBT's.
        let spread = |outputs: usize, path: &str| {
            let mut p = psbt(vec![(foreign(), None)], None);
            let mut template = p.unsigned_tx.output[0].clone();
            template.value = Amount::from_sat(10);
            p.unsigned_tx.output = vec![template; outputs];
            p.outputs = vec![Default::default(); outputs];
            let all = forged(&group, 4 * outputs as u32, path);
            for (output, chunk) in p.outputs.iter_mut().zip(all.chunks(4)) {
                output.tap_key_origins = chunk.iter().cloned().collect();
            }
            p
        };
        assert!(wallet
            .analyze(&spread(MAX_PSBT_WALLET_ORIGINS / 4, "86'/1'/0'/1/3"))
            .is_ok());
        assert!(wallet
            .analyze(&spread(MAX_PSBT_WALLET_ORIGINS / 4 + 1, "86'/1'/0'/1/3"))
            .is_err());
        // Outputs naming a receive path are never derived, so not counted.
        assert!(wallet
            .analyze(&spread(MAX_PSBT_WALLET_ORIGINS / 4 + 1, "86'/1'/0'/0/3"))
            .is_ok());
        // Inputs count too, on any wallet path.
        let (_, spk) = child(&group, &[0, 3]);
        let inputs = |n: usize| {
            let mut p = psbt(vec![(spk.clone(), None); n], None);
            let all = forged(&group, 4 * n as u32, "86'/1'/0'/0/9");
            for (input, chunk) in p.inputs.iter_mut().zip(all.chunks(4)) {
                input.tap_key_origins = chunk.iter().cloned().collect();
            }
            p
        };
        assert!(wallet.analyze(&inputs(MAX_PSBT_WALLET_ORIGINS / 4)).is_ok());
        assert!(wallet
            .analyze(&inputs(MAX_PSBT_WALLET_ORIGINS / 4 + 1))
            .is_err());
    }

    #[test]
    fn origins_are_not_read_for_an_output_that_is_not_taproot() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        let (k0, _) = child(&group, &[0, 3]);
        let p2wpkh = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
        let mut p = psbt(
            vec![(p2wpkh, Some(origin(&group, k0, "86'/1'/0'/0/3")))],
            None,
        );
        for (k, o) in forged(&group, MAX_WALLET_ORIGINS as u32, "86'/1'/0'/0/9") {
            p.inputs[0].tap_key_origins.insert(k, o);
        }
        let (_, spends) = wallet.analyze(&p).unwrap();
        assert!(spends.is_empty());
    }

    const OTHER_CHAINCODE: [u8; 32] = [7u8; 32];

    fn child_on(group: &[u8; 32], chaincode: &[u8; 32], path: &[u32]) -> ([u8; 32], ScriptBuf) {
        let internal = taproot::internal_key(group, chaincode, path).unwrap();
        (
            internal,
            TaprootTweak::default().script_pubkey(&internal).unwrap(),
        )
    }

    fn bip86_descriptor(group: &[u8; 32], chaincode: &[u8; 32]) -> String {
        DescriptorExport::from_frost_wallet(group, chaincode, None, NET)
            .unwrap()
            .external_descriptor()
            .to_string()
    }

    /// A wallet whose latest version is on `latest` and whose older one is on
    /// `older`.
    fn two_chains(group: &[u8; 32], latest: [u8; 32], older: [u8; 32]) -> FrostWallet {
        let mut wallet =
            FrostWallet::new(*group, latest, &bip86_descriptor(group, &latest), NET).unwrap();
        wallet.add_older(&bip86_descriptor(group, &older)).unwrap();
        wallet
    }

    #[test]
    fn inputs_on_two_chains_at_one_path_sign_under_their_own_chaincode() {
        let (shares, group) = new_group();
        let legacy = legacy_chaincode(&group);
        let wallet = two_chains(&group, OTHER_CHAINCODE, legacy);
        let (kl, sl) = child_on(&group, &legacy, &[0, 3]);
        let (ko, so) = child_on(&group, &OTHER_CHAINCODE, &[0, 3]);
        assert_ne!(sl, so);
        // Either origin form may name either chain: the spent script decides.
        let mut p = psbt(
            vec![
                (sl.clone(), Some(origin(&group, kl, "86'/1'/0'/0/3"))),
                (so.clone(), Some(origin(&group, ko, "0/3"))),
                (sl.clone(), Some(origin(&group, kl, "0/3"))),
                (so.clone(), Some(origin(&group, ko, "86'/1'/0'/0/3"))),
            ],
            None,
        );
        let (analysis, spends) = wallet.analyze(&p).unwrap();
        assert_eq!(analysis.signable_inputs, vec![0, 1, 2, 3]);
        for (spend, (chaincode, script)) in spends.iter().zip([
            (legacy, &sl),
            (OTHER_CHAINCODE, &so),
            (legacy, &sl),
            (OTHER_CHAINCODE, &so),
        ]) {
            assert_eq!(spend.path, vec![0, 3]);
            assert_eq!(spend.chaincode, chaincode, "input {}", spend.input);
            assert_eq!(&spend.script_pubkey, script);
        }
        // apply_signatures verifies each signature against its output key.
        sign_all(&shares, &mut p, &spends);
        assert!(p.inputs.iter().all(|i| i.tap_key_sig.is_some()));

        // Signing every input under one chaincode does not verify.
        let hashes = sighashes(&p, &spends).unwrap();
        let wrong = sign_key_path_spend_with_local_shares(
            &shares[..2],
            &hashes[1],
            &legacy,
            &spends[1].path,
            spends[1].tweak,
            &spends[1].script_pubkey,
        );
        assert!(wrong.is_err());
    }

    #[test]
    fn an_origin_on_a_script_of_neither_chain_is_not_signable() {
        let (_, group) = new_group();
        let wallet = two_chains(&group, OTHER_CHAINCODE, legacy_chaincode(&group));
        let (k, s) = child_on(&group, &[9u8; 32], &[0, 3]);
        for path in ["0/3", "86'/1'/0'/0/3"] {
            let (analysis, spends) = wallet
                .analyze(&psbt(
                    vec![(s.clone(), Some(origin(&group, k, path)))],
                    None,
                ))
                .unwrap();
            assert!(analysis.signable_inputs.is_empty(), "{path}");
            assert!(spends.is_empty(), "{path}");
        }
        // The real key of one chain named on a path of the other is refused too.
        let (_, so) = child_on(&group, &OTHER_CHAINCODE, &[0, 3]);
        let (kl, _) = child_on(&group, &legacy_chaincode(&group), &[0, 3]);
        let (analysis, _) = wallet
            .analyze(&psbt(vec![(so, Some(origin(&group, kl, "0/3")))], None))
            .unwrap();
        assert!(analysis.signable_inputs.is_empty());
    }

    #[test]
    fn change_is_only_on_the_latest_versions_chain() {
        let (_, group) = new_group();
        let legacy = legacy_chaincode(&group);
        for (latest, older) in [(OTHER_CHAINCODE, legacy), (legacy, OTHER_CHAINCODE)] {
            let wallet = two_chains(&group, latest, older);
            let (ki, si) = child_on(&group, &older, &[0, 3]);
            let input = (si, Some(origin(&group, ki, "0/3")));
            for (chaincode, change) in [(latest, true), (older, false)] {
                let (k, s) = child_on(&group, &chaincode, &[1, 4]);
                for path in ["1/4", "86'/1'/0'/1/4"] {
                    let (analysis, spends) = wallet
                        .analyze(&psbt(
                            vec![input.clone()],
                            Some((s.clone(), origin(&group, k, path))),
                        ))
                        .unwrap();
                    assert_eq!(spends.len(), 1);
                    assert_eq!(
                        analysis.outputs[1].is_change,
                        change,
                        "latest is legacy: {}, paying {path} on the {} chain",
                        latest == legacy,
                        if change { "latest" } else { "older" }
                    );
                }
            }
        }
    }

    #[test]
    fn a_descriptor_whose_xpub_is_not_the_depth_0_group_key_is_refused() {
        use bitcoin::bip32::{ChainCode, Xpub};
        let (_, group) = new_group();
        let (_, other) = new_group();
        let legacy = legacy_chaincode(&group);
        let xpub = |key: &[u8; 32], depth: u8| {
            let mut lifted = [0x02; 33];
            lifted[1..].copy_from_slice(key);
            Xpub {
                network: bitcoin::NetworkKind::Test,
                depth,
                parent_fingerprint: Fingerprint::from([0; 4]),
                child_number: ChildNumber::from_normal_idx(0).unwrap(),
                public_key: bitcoin::secp256k1::PublicKey::from_slice(&lifted).unwrap(),
                chain_code: ChainCode::from(legacy),
            }
        };
        let deeper = format!("tr({}/0/*)", xpub(&group, 1));
        let theirs = format!("tr({}/0/*)", xpub(&other, 0));
        let ours = format!("tr({}/0/*)", xpub(&group, 0));
        assert_eq!(descriptor_chaincode(&group, &ours).unwrap(), Some(legacy));
        assert_eq!(
            descriptor_chaincode(&group, &format!("tr({})", hex::encode(group))).unwrap(),
            None
        );
        for (label, desc) in [("depth 1", &deeper), ("another key", &theirs)] {
            assert!(descriptor_chaincode(&group, desc).is_err(), "{label}");
            assert!(
                FrostWallet::new(group, legacy, desc, NET).is_err(),
                "{label}"
            );
            assert!(bip86(&group).add_older(desc).is_err(), "{label}");
        }
        FrostWallet::new(group, legacy, &ours, NET).unwrap();
    }

    #[test]
    fn derivation_work_stays_bounded_with_two_chains() {
        let (_, group) = new_group();
        let legacy = legacy_chaincode(&group);
        let wallet = two_chains(&group, OTHER_CHAINCODE, legacy);
        let (k0, s0) = child_on(&group, &legacy, &[0, 3]);
        let (kc, sc) = child_on(&group, &OTHER_CHAINCODE, &[1, 8]);
        let padded = |extra: u32| {
            let mut p = psbt(
                vec![(s0.clone(), Some(origin(&group, k0, "0/3")))],
                Some((sc.clone(), origin(&group, kc, "1/8"))),
            );
            for (k, o) in forged(&group, extra, "0/9") {
                p.inputs[0].tap_key_origins.insert(k, o);
            }
            for (k, o) in forged(&group, extra, "1/9") {
                p.outputs[1].tap_key_origins.insert(k, o);
            }
            p
        };
        let (analysis, spends) = wallet
            .analyze(&padded(MAX_WALLET_ORIGINS as u32 - 1))
            .unwrap();
        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].chaincode, legacy);
        assert!(analysis.outputs[1].is_change);
        assert!(wallet.analyze(&padded(MAX_WALLET_ORIGINS as u32)).is_err());

        let inputs = |n: usize| {
            let mut p = psbt(vec![(s0.clone(), None); n], None);
            let all = forged(&group, 4 * n as u32, "0/9");
            for (input, chunk) in p.inputs.iter_mut().zip(all.chunks(4)) {
                input.tap_key_origins = chunk.iter().cloned().collect();
            }
            p
        };
        assert!(wallet.analyze(&inputs(MAX_PSBT_WALLET_ORIGINS / 4)).is_ok());
        assert!(wallet
            .analyze(&inputs(MAX_PSBT_WALLET_ORIGINS / 4 + 1))
            .is_err());

        // The chains, and so the derivations one input costs, are bounded too.
        let mut wallet = two_chains(&group, OTHER_CHAINCODE, legacy);
        for seed in 1..=(MAX_WALLET_ORIGINS as u8 - 2) {
            wallet
                .add_older(&bip86_descriptor(&group, &[seed; 32]))
                .unwrap();
        }
        assert_eq!(wallet.chains.len(), MAX_WALLET_ORIGINS);
        wallet
            .add_older(&bip86_descriptor(&group, &legacy))
            .unwrap();
        assert!(wallet
            .add_older(&bip86_descriptor(&group, &[0xee; 32]))
            .is_err());
    }

    fn stored(group: &[u8; 32], external: String, network: &str, version: u32) -> WalletDescriptor {
        WalletDescriptor {
            group_pubkey: *group,
            external_descriptor: external,
            internal_descriptor: String::new(),
            network: network.into(),
            created_at: 0,
            device_registrations: Vec::new(),
            policy_hash: [0; 32],
            version,
            previous_descriptor_hash: None,
            policy: None,
        }
    }

    /// The chains a co-signer knows follow the rule the group's wallet is built
    /// with: each stored BIP-86 version's on the latest network, and the legacy
    /// chain only while none is stored.
    #[test]
    fn group_wallet_chaincodes_follow_the_stored_versions() {
        let (_, group) = new_group();
        let (_, other) = new_group();
        let legacy = legacy_chaincode(&group);
        let chains = |versions: &[WalletDescriptor]| {
            group_wallet_chaincodes(&group, versions, None)
                .unwrap()
                .to_vec()
        };
        let other_bip86 = bip86_descriptor(&group, &OTHER_CHAINCODE);
        assert_eq!(chains(&[]), vec![legacy]);
        let recovery = stored(&group, recovery_descriptor(&group, 21), "regtest", 1);
        assert_eq!(chains(std::slice::from_ref(&recovery)), vec![legacy]);
        let moved = [
            recovery.clone(),
            stored(&group, other_bip86.clone(), "regtest", 2),
            stored(&other, bip86_descriptor(&other, &[9; 32]), "regtest", 3),
        ];
        assert_eq!(chains(&moved), vec![OTHER_CHAINCODE]);
        let both = [
            stored(&group, bip86_descriptor(&group, &legacy), "regtest", 1),
            stored(&group, other_bip86.clone(), "regtest", 2),
        ];
        assert_eq!(chains(&both), vec![legacy, OTHER_CHAINCODE]);
        // A chain stays known whatever network the latest version is for, and
        // a version on another network is on its own chain too.
        let signet = DescriptorExport::from_frost_wallet(&group, &[9; 32], None, Network::Signet)
            .unwrap()
            .external_descriptor()
            .to_string();
        let across_networks = [
            stored(&group, other_bip86.clone(), "regtest", 1),
            stored(&group, recovery_descriptor(&group, 21), "signet", 2),
            stored(&group, signet, "signet", 3),
        ];
        assert_eq!(chains(&across_networks), vec![OTHER_CHAINCODE, [9; 32]]);
        // A version on a network that does not parse is skipped, and when it
        // leaves no BIP-86 version the chains are unavailable, not the legacy one.
        let unknown = stored(&group, other_bip86.clone(), "nowhere", 1);
        let e = group_wallet_chaincodes(&group, std::slice::from_ref(&unknown), None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("unavailable"), "{e}");
        assert!(
            group_wallet_chaincodes(&group, &[unknown.clone(), recovery.clone()], None).is_err()
        );
        assert_eq!(
            chains(&[
                unknown,
                stored(&group, bip86_descriptor(&group, &legacy), "regtest", 2)
            ]),
            vec![legacy]
        );
    }

    /// A group whose shares carry their own chaincode knows that chain and
    /// each stored BIP-86 version's, and the legacy one only through a stored
    /// version on it.
    #[test]
    fn a_group_with_its_own_chaincode_never_falls_back_to_the_legacy_chain() {
        let (_, group) = new_group();
        let legacy = legacy_chaincode(&group);
        let own = [5u8; 32];
        let chains = |versions: &[WalletDescriptor]| {
            group_wallet_chaincodes(&group, versions, Some(&own))
                .unwrap()
                .to_vec()
        };
        assert_eq!(chains(&[]), vec![own]);
        let recovery = stored(&group, recovery_descriptor(&group, 21), "regtest", 1);
        assert_eq!(chains(std::slice::from_ref(&recovery)), vec![own]);
        let on_own = stored(&group, bip86_descriptor(&group, &own), "regtest", 2);
        assert_eq!(chains(&[recovery.clone(), on_own.clone()]), vec![own]);
        let other = stored(
            &group,
            bip86_descriptor(&group, &OTHER_CHAINCODE),
            "regtest",
            3,
        );
        assert_eq!(chains(&[on_own, other]), vec![own, OTHER_CHAINCODE]);
        let on_legacy = stored(&group, bip86_descriptor(&group, &legacy), "regtest", 1);
        assert_eq!(chains(&[on_legacy]), vec![legacy, own]);
        let unknown = stored(&group, bip86_descriptor(&group, &own), "nowhere", 1);
        assert!(group_wallet_chaincodes(&group, &[unknown, recovery], Some(&own)).is_err());
    }

    /// keep-core's BIP-86 wallet tests, which cannot parse descriptors, agree
    /// with [`bip86_wallet_chaincode`] on the descriptors a group stores,
    /// key origin, chain and network included.
    #[test]
    fn keep_core_recognizes_exactly_the_legacy_bip86_wallets() {
        use keep_core::frost_bip32::is_legacy_bip86_wallet;
        let (_, group) = new_group();
        let (_, other) = new_group();
        let legacy = legacy_chaincode(&group);
        let fingerprint = DescriptorExport::pubkey_fingerprint(&group);
        let xpub = DescriptorExport::frost_group_xpub(&group, &legacy, NET).unwrap();
        let mut cases = vec![
            bip86_descriptor(&group, &OTHER_CHAINCODE),
            recovery_descriptor(&group, 21),
            format!("tr({xpub}/0/*,pk({xpub}/1/*))"),
            format!("tr({xpub}/0/0)"),
            format!("tr({xpub}/0/*)"),
            format!("tr([{fingerprint}]{xpub}/0/*)"),
            format!("tr([deadbeef/86'/1'/0']{xpub}/0/*)"),
            format!("tr([deadbeef/86'/0'/0']{xpub}/0/*)"),
            format!("tr([deadbeef]{xpub}/0/*)"),
            format!("tr([{fingerprint}/86'/2'/0']{xpub}/0/*)"),
            format!("tr([{fingerprint}/86'/1'/1']{xpub}/0/*)"),
            format!("tr([{fingerprint}/84'/1'/0']{xpub}/0/*)"),
            format!("tr([{fingerprint}/86h/1h/0h]{xpub}/0/*)"),
            format!("tr([{fingerprint}/86'/1']{xpub}/0/*)"),
            format!("tr({xpub}/<0;1>/*)"),
            format!("tr([{fingerprint}/86'/1'/0']{xpub}/<0;1>/*)"),
            format!("tr([deadbeef/86'/1'/0']{xpub}/<0;1>/*)"),
            format!("tr({xpub}/<1;0>/*)"),
            format!("tr({xpub}/<0;2>/*)"),
            format!("tr({xpub}/<0;1;2>/*)"),
            format!("tr({xpub}/<0;1>/0)"),
            format!("tr({xpub}/00/*)"),
            format!("tr([{fingerprint}]{xpub}/<00;01>/*)"),
            format!("tr({xpub}/<01;00>/*)"),
            format!("tr({xpub}/0h/*)"),
            format!("tr({xpub}/0/*h)"),
            format!("tr({xpub}/5/0/*)"),
            format!("tr([{fingerprint}/]{xpub}/0/*)"),
            format!(" tr({xpub}/0/*)"),
            format!("tr({xpub}/0/*) "),
        ];
        for equivalent in [
            format!("tr({xpub}/00/*)"),
            format!("tr([{fingerprint}]{xpub}/<00;01>/*)"),
        ] {
            assert!(
                is_legacy_bip86_wallet(&group, &equivalent, "regtest"),
                "{equivalent}"
            );
        }
        let multipath = format!("tr([{fingerprint}/86'/1'/0']{xpub}/<0;1>/*)");
        assert!(is_legacy_bip86_wallet(&group, &multipath, "regtest"));
        assert_eq!(
            bip86_wallet_chaincode(&group, &multipath, NET),
            Some(legacy)
        );
        for network in [NET, Network::Bitcoin] {
            let desc = DescriptorExport::from_frost_wallet(&group, &legacy, None, network).unwrap();
            cases.push(desc.external_descriptor().to_string());
            cases.push(desc.internal_descriptor().unwrap());
            let name = network.to_string();
            assert!(is_legacy_bip86_wallet(
                &group,
                desc.external_descriptor(),
                &name
            ));
            assert!(!is_legacy_bip86_wallet(
                &other,
                desc.external_descriptor(),
                &name
            ));
        }
        let regtest = DescriptorExport::from_frost_wallet(&group, &legacy, None, NET).unwrap();
        assert!(!is_legacy_bip86_wallet(
            &group,
            regtest.external_descriptor(),
            "bitcoin"
        ));
        assert!(is_legacy_bip86_wallet(
            &group,
            regtest.external_descriptor(),
            "Signet"
        ));
        assert!(!is_legacy_bip86_wallet(
            &group,
            regtest.external_descriptor(),
            "nowhere"
        ));
        let other_xpub = DescriptorExport::frost_group_xpub(&group, &OTHER_CHAINCODE, NET).unwrap();
        cases.extend([
            format!("tr({other_xpub}/<0;1>/*)"),
            format!("tr([{fingerprint}/86'/1'/0']{other_xpub}/0/*)"),
            format!("tr([deadbeef/86'/1'/0']{other_xpub}/0/*)"),
            format!("tr({other_xpub}/1/*)"),
        ]);
        for network in [NET, Network::Bitcoin] {
            for desc in &cases {
                let chaincode = bip86_wallet_chaincode(&group, desc, network);
                assert_eq!(
                    is_legacy_bip86_wallet(&group, desc, &network.to_string()),
                    chaincode == Some(legacy),
                    "{network} {desc}"
                );
                assert_eq!(
                    keep_core::frost_bip32::bip86_wallet_chaincode(
                        &group,
                        desc,
                        &network.to_string()
                    ),
                    chaincode,
                    "{network} {desc}"
                );
            }
        }
    }

    #[test]
    fn bip86_wallet_chaincode_names_only_the_groups_ranged_wallets() {
        let (_, group) = new_group();
        let (_, other) = new_group();
        let legacy = legacy_chaincode(&group);
        for chaincode in [legacy, OTHER_CHAINCODE] {
            let desc = bip86_descriptor(&group, &chaincode);
            assert_eq!(bip86_wallet_chaincode(&group, &desc, NET), Some(chaincode));
            let internal = DescriptorExport::from_frost_wallet(&group, &chaincode, None, NET)
                .unwrap()
                .internal_descriptor()
                .unwrap();
            assert_eq!(bip86_wallet_chaincode(&group, &internal, NET), None);
        }
        let xpub = DescriptorExport::frost_group_xpub(&group, &legacy, NET).unwrap();
        for desc in [
            recovery_descriptor(&group, 21),
            format!("tr({})", hex::encode(group)),
            format!("tr({xpub})"),
            format!("tr({xpub}/0/0)"),
            bip86_descriptor(&other, &legacy_chaincode(&other)),
            "not a descriptor".to_string(),
        ] {
            assert_eq!(bip86_wallet_chaincode(&group, &desc, NET), None, "{desc}");
        }
    }

    /// A BIP-322 simple signature by the group for `script_pubkey`, checked
    /// against the output key over a sighash computed here.
    fn sign_message(shares: &[SharePackage], wallet: &FrostWallet, script_pubkey: &ScriptBuf) {
        let mut p = crate::bip322::to_sign(script_pubkey, b"payout to the group").unwrap();
        p.inputs[0].tap_key_origins = wallet.origins_for(script_pubkey, 10).unwrap().unwrap();
        let (_, spends) = wallet.analyze(&p).unwrap();
        assert_eq!(spends.len(), 1);
        sign_all(shares, &mut p, &spends);

        use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
        let witness: Witness = bitcoin::consensus::deserialize(
            &STANDARD
                .decode(crate::bip322::simple_signature(&p).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(witness.len(), 1);
        let sighash = SighashCache::new(&p.unsigned_tx)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[p.inputs[0].witness_utxo.clone().unwrap()]),
                TapSighashType::Default,
            )
            .unwrap();
        bitcoin::secp256k1::Secp256k1::verification_only()
            .verify_schnorr(
                &bitcoin::secp256k1::schnorr::Signature::from_slice(&witness[0]).unwrap(),
                &bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array()),
                &XOnlyPublicKey::from_slice(&script_pubkey.as_bytes()[2..]).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn the_group_signs_a_message_for_its_receive_change_and_recovery_addresses() {
        let (shares, group) = new_group();
        let wallet = bip86(&group);
        sign_message(&shares, &wallet, &child(&group, &[0, 4]).1);
        sign_message(&shares, &wallet, &child(&group, &[1, 9]).1);

        let recovery_key = hex::encode(&foreign().as_bytes()[2..34]);
        let descriptor = format!("tr({},pk({recovery_key}))", hex::encode(group));
        let recovery = FrostWallet::new(group, legacy_chaincode(&group), &descriptor, NET).unwrap();
        let script_pubkey = recovery.singles[0].0.clone();
        sign_message(&shares, &recovery, &script_pubkey);
    }

    #[test]
    fn an_address_past_the_limit_or_not_the_groups_has_no_origins() {
        let (_, group) = new_group();
        let wallet = bip86(&group);
        assert!(wallet
            .origins_for(&child(&group, &[0, 10]).1, 10)
            .unwrap()
            .is_none());
        assert!(wallet
            .origins_for(&child(&group, &[0, 9]).1, 10)
            .unwrap()
            .is_some());
        assert!(wallet.origins_for(&foreign(), 10).unwrap().is_none());
    }

    /// The ranged wallets admitted are those under an origin the signer maps
    /// back to the group: none, the group fingerprint alone, or the group
    /// fingerprint at 86'/coin'/0' for the network. Any other origin passes
    /// the first-address check but builds PSBTs no path can be read from, so it
    /// is refused both as a known chain and as a wallet version.
    #[test]
    fn only_origins_the_signer_maps_are_wallets() {
        let (_, group) = new_group();
        let (_, other) = new_group();
        let legacy = legacy_chaincode(&group);
        let fp = DescriptorExport::pubkey_fingerprint(&group);
        let foreign = DescriptorExport::pubkey_fingerprint(&other);
        let coin = coin_type(NET);
        let wrong_coin = 1 - coin;
        for chaincode in [legacy, OTHER_CHAINCODE] {
            let xpub = DescriptorExport::frost_group_xpub(&group, &chaincode, NET).unwrap();
            let accepted = [
                bip86_descriptor(&group, &chaincode),
                format!("tr({xpub}/0/*)"),
                format!("tr([{fp}]{xpub}/0/*)"),
                format!("tr([{fp}/86'/{coin}'/0']{xpub}/0/*)"),
            ];
            for desc in &accepted {
                assert_eq!(
                    bip86_wallet_chaincode(&group, desc, NET),
                    Some(chaincode),
                    "{desc}"
                );
                let mut wallet =
                    FrostWallet::new(group, chaincode, &bip86_descriptor(&group, &chaincode), NET)
                        .unwrap();
                wallet
                    .add_older(desc)
                    .unwrap_or_else(|e| panic!("{desc}: {e}"));
            }
            // A multipath key is held to the same origin rule. It is not a
            // wallet here either way, since its first address cannot be derived.
            let origin_of = |desc: &str| {
                let parsed: Descriptor<DescriptorPublicKey> = desc.parse().unwrap();
                let Descriptor::Tr(tr) = parsed else {
                    unreachable!()
                };
                wallet_origin_is_signable(
                    tr.internal_key(),
                    Fingerprint::from_str(&fp).unwrap(),
                    NET,
                )
            };
            assert!(origin_of(&format!("tr([{fp}]{xpub}/<0;1>/*)")));
            assert!(origin_of(&format!(
                "tr([{fp}/86'/{coin}'/0']{xpub}/<0;1>/*)"
            )));
            assert!(!origin_of(&format!(
                "tr([{fp}/86'/{coin}'/1']{xpub}/<0;1>/*)"
            )));
            assert!(!origin_of(&format!("tr([{foreign}]{xpub}/<0;1>/*)")));
            let rejected = [
                format!("tr([{fp}/86'/{coin}'/1']{xpub}/0/*)"),
                format!("tr([{fp}/86'/{wrong_coin}'/0']{xpub}/0/*)"),
                format!("tr([{foreign}]{xpub}/0/*)"),
                format!("tr([{foreign}/86'/{coin}'/0']{xpub}/0/*)"),
                format!("tr([{fp}/86/{coin}/0]{xpub}/0/*)"),
                format!("tr([{fp}/86'/{coin}'/0'/0]{xpub}/0/*)"),
            ];
            for desc in &rejected {
                assert_eq!(bip86_wallet_chaincode(&group, desc, NET), None, "{desc}");
                let mut wallet =
                    FrostWallet::new(group, chaincode, &bip86_descriptor(&group, &chaincode), NET)
                        .unwrap();
                let e = wallet.add_older(desc).expect_err(desc);
                assert!(e.to_string().contains("key origin"), "{desc}: {e}");
                assert!(
                    FrostWallet::new(group, chaincode, desc, NET).is_err(),
                    "{desc}"
                );
            }
        }
    }
}
