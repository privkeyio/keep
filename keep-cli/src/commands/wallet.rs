// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::ExposeSecret;
use tracing::debug;

use keep_core::error::{KeepError, Result};
use keep_core::wallet::{WalletDescriptor, INITIAL_DESCRIPTOR_VERSION};
use keep_core::Keep;

use crate::cli::WalletExportFormat;
use crate::output::Output;

use super::{get_confirm, get_password};

/// Build a `KeepDescriptorLookup` from an `Arc<Mutex<Keep>>`. Logs a warning
/// and returns no match when the vault is locked or the mutex is poisoned.
fn descriptor_lookup_for(
    keep: Arc<Mutex<Keep>>,
) -> keep_frost_net::KeepDescriptorLookup<
    impl Fn() -> Option<Vec<WalletDescriptor>> + Send + Sync + 'static,
> {
    keep_frost_net::KeepDescriptorLookup::new(move || {
        let guard = keep.lock().ok()?;
        guard.list_all_wallet_descriptor_versions().ok()
    })
}

/// Parse a FROST group identifier as either bech32 npub or 32-byte hex.
///
/// CLI help for every wallet `--group` argument advertises "npub or hex"; this
/// makes both inputs work.
fn parse_group_hex(group_id: &str) -> Result<[u8; 32]> {
    if group_id.starts_with("npub1") {
        return keep_core::keys::npub_to_bytes(group_id);
    }
    let bytes = hex::decode(group_id)
        .map_err(|e| KeepError::InvalidInput(format!("expected npub or 32-byte hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| KeepError::InvalidInput("group pubkey must be 32 bytes".into()))
}

/// Sign the inputs of a PSBT that spend this FROST group's own taproot outputs
/// on the key path, with co-signers over `relay` or, with `local`, with
/// threshold shares held in this vault.
#[allow(clippy::too_many_arguments)]
pub fn cmd_wallet_sign(
    out: &Output,
    path: &Path,
    group: &str,
    psbt_path: &str,
    output_path: Option<&str>,
    local: bool,
    share_index: Option<u16>,
    relay: &str,
    timeout_secs: u64,
    any_network: bool,
    yes: bool,
) -> Result<()> {
    use crate::commands::bitcoin::{read_psbt_file, write_signed_psbt};

    let group_pubkey = parse_group_id(group)?;
    let psbt = read_psbt_file(psbt_path)?;
    let keep = open_unlocked(out, path, || get_password("Enter password"))?;
    let (psbt, signed) = sign_group_psbt(
        out,
        path,
        keep,
        group_pubkey,
        psbt,
        local,
        share_index,
        relay,
        timeout_secs,
        Review::Spend { any_network, yes },
    )?;
    write_signed_psbt(out, &psbt, output_path, signed)
}

/// What the signer is shown and asked before a group's signing round.
#[derive(Clone, Copy)]
pub(crate) enum Review<'a> {
    /// A PSBT, which may spend the group's coins on mainnet as well when its
    /// wallet is on a test network.
    Spend { any_network: bool, yes: bool },
    /// A BIP-322 message for one of the group's addresses, whose `to_sign`
    /// spends an output no transaction can create, so it is signed on any
    /// network.
    Message {
        address: &'a str,
        message: &'a str,
        yes: bool,
    },
}

/// The first receive and change addresses of each chain searched for the
/// address a message is signed for.
const MESSAGE_ADDRESS_LIMIT: u32 = 1000;

/// Sign `message` for `address`, one of the group's, with a BIP-322 simple
/// signature from threshold shares held in this vault. Co-signers refuse a
/// message proof, since they are not shown the message.
pub fn cmd_wallet_sign_message(
    out: &Output,
    path: &Path,
    group: &str,
    address: &str,
    message: &str,
    yes: bool,
) -> Result<()> {
    let group_pubkey = parse_group_id(group)?;
    let keep = open_unlocked(out, path, || get_password("Enter password"))?;
    let (wallet, network) = stored_group_wallet(&keep, &group_pubkey)?;
    let script_pubkey = keep_bitcoin::bitcoin::Address::from_str(address)
        .map_err(|e| KeepError::InvalidInput(format!("invalid address: {e}")))?
        .require_network(network)
        .map_err(|e| KeepError::InvalidInput(format!("address: {e}")))?
        .script_pubkey();
    let origins = wallet
        .origins_for(&script_pubkey, MESSAGE_ADDRESS_LIMIT)
        .map_err(|e| KeepError::Runtime(e.to_string()))?
        .ok_or_else(|| {
            KeepError::InvalidInput(format!(
                "{address} is not among the first {MESSAGE_ADDRESS_LIMIT} receive or change \
                 addresses of this group's wallet"
            ))
        })?;
    let mut psbt = keep_bitcoin::bip322::to_sign(&script_pubkey, message.as_bytes())
        .map_err(|e| KeepError::Runtime(e.to_string()))?;
    psbt.inputs[0].tap_key_origins = origins;
    let (psbt, _) = sign_group_psbt(
        out,
        path,
        keep,
        group_pubkey,
        psbt,
        true,
        None,
        "",
        0,
        Review::Message {
            address,
            message,
            yes,
        },
    )?;
    let signature = keep_bitcoin::bip322::simple_signature(&psbt)
        .map_err(|e| KeepError::Runtime(e.to_string()))?;
    out.newline();
    out.success("Signed the message");
    out.newline();
    println!("{signature}");
    Ok(())
}

/// The vault at `path`, unlocked with the password `password` supplies once the
/// vault is open.
pub(crate) fn open_unlocked(
    out: &Output,
    path: &Path,
    password: impl FnOnce() -> Result<secrecy::SecretString>,
) -> Result<Keep> {
    let mut keep = Keep::open(path)?;
    let password = password()?;
    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    drop(password);
    spinner.finish();
    Ok(keep)
}

/// What [`cmd_wallet_sign`] does between reading the PSBT and writing it, with
/// the unlocked vault: returns the PSBT with the group's key-path signatures
/// and how many inputs they sign.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_group_psbt(
    out: &Output,
    path: &Path,
    mut keep: Keep,
    group_pubkey: [u8; 32],
    mut psbt: keep_bitcoin::bitcoin::Psbt,
    local: bool,
    share_index: Option<u16>,
    relay: &str,
    timeout_secs: u64,
    review: Review<'_>,
) -> Result<(keep_bitcoin::bitcoin::Psbt, usize)> {
    use crate::commands::bitcoin::{confirm_sign, print_analysis};
    use keep_bitcoin::frost_psbt;
    use keep_core::frost::taproot::KeyPathSpendRequest;

    let (wallet, network) = stored_group_wallet(&keep, &group_pubkey)?;
    let message_proof = keep_bitcoin::bip322::is_message_proof(&psbt.unsigned_tx);
    if message_proof != matches!(review, Review::Message { .. }) {
        return Err(KeepError::InvalidInput(if message_proof {
            format!("this PSBT {}", keep_bitcoin::bip322::MESSAGE_PROOF_REFUSAL)
        } else {
            "a message is signed only over its own BIP-322 transaction".into()
        }));
    }
    // The group key and the unhardened path below it do not depend on the
    // network, so a test-network PSBT names the same outputs as mainnet.
    if let Review::Spend {
        any_network: false, ..
    } = review
    {
        if network != keep_bitcoin::Network::Bitcoin {
            return Err(KeepError::InvalidInput(format!(
                "this group's wallet is on {network}, but its outputs are the same scripts on \
                 mainnet, so these signatures would spend them there too; pass --any-network \
                 to sign anyway"
            )));
        }
    }
    let (analysis, spends) = wallet
        .analyze(&psbt)
        .map_err(|e| KeepError::Runtime(e.to_string()))?;
    if let Review::Spend { .. } = review {
        print_analysis(out, &analysis, true);
    }
    if spends.is_empty() {
        return Err(KeepError::Runtime(
            "no input in this PSBT spends one of this group's addresses".into(),
        ));
    }
    match review {
        Review::Spend { yes, .. } => {
            if network != keep_bitcoin::Network::Bitcoin {
                out.warn(&format!(
                    "Addresses are shown for {network}, but these outputs are the same scripts \
                     on mainnet: if this PSBT spends mainnet coins, signing it spends them"
                ));
            }
            confirm_sign(yes, "Sign this PSBT?")?;
        }
        Review::Message {
            address,
            message,
            yes,
        } => {
            out.newline();
            out.header("BIP-322 Message");
            out.field("Address", address);
            out.field("Message", &format!("{message:?}"));
            if network != keep_bitcoin::Network::Bitcoin {
                out.warn(&format!(
                    "The address is shown for {network}, but a BIP-322 signature commits only \
                     to its script, so it proves the same mainnet address too"
                ));
            }
            confirm_sign(yes, "Sign this message?")?;
        }
    }

    let sighashes =
        frost_psbt::sighashes(&psbt, &spends).map_err(|e| KeepError::Runtime(e.to_string()))?;
    let txid = psbt.unsigned_tx.compute_txid();
    let context = |input: usize| match review {
        Review::Spend { .. } => format!("key-path spend of txid {txid} input {input}"),
        Review::Message {
            address, message, ..
        } => format!(
            "BIP-322 message for {address}, message hash {}",
            hex::encode(keep_bitcoin::bip322::message_hash(message.as_bytes()))
        ),
    };
    let requests: Vec<KeyPathSpendRequest> = spends
        .iter()
        .zip(&sighashes)
        .map(|(s, sighash)| KeyPathSpendRequest {
            sighash: *sighash,
            path: s.path.clone(),
            chaincode: s.chaincode,
            tweak: s.tweak,
            script_pubkey: s.script_pubkey.clone(),
            context: context(s.input),
        })
        .collect();
    let signatures = if local {
        keep.frost_sign_key_path_spends(&group_pubkey, &requests)?
    } else {
        let share = match share_index {
            Some(idx) => keep.frost_get_share_by_index(&group_pubkey, idx)?,
            None => keep.frost_get_share(&group_pubkey)?,
        };
        let network_spends = spends
            .iter()
            .zip(requests)
            .map(|(s, request)| {
                Ok(crate::commands::frost_network::NetworkKeyPathSpend {
                    payload: keep_frost_net::BitcoinSighashPayload::for_key_spend(
                        &psbt,
                        s.input,
                        s.sighash_type,
                    )
                    .map_err(|e| KeepError::Runtime(e.to_string()))?,
                    request,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let versions = keep.list_wallet_descriptor_versions(&group_pubkey)?;
        // The share lives in the node for the round; the vault is locked first
        // so its master key is not held through the network wait.
        keep.lock();
        drop(keep);
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;
        rt.block_on(crate::commands::frost_network::key_path_spend_round(
            out,
            path,
            share,
            versions,
            relay,
            Duration::from_secs(timeout_secs),
            network_spends,
        ))?
    };

    frost_psbt::apply_signatures(&mut psbt, &spends, &sighashes, &signatures)
        .map_err(|e| KeepError::Runtime(e.to_string()))?;
    Ok((psbt, spends.len()))
}

/// The group's wallet over its stored versions, on the latest version's
/// network. The latest version decides change; older ones still hold coins the
/// group can spend, so their outputs are signable but paying them is not change.
fn stored_group_wallet(
    keep: &Keep,
    group_pubkey: &[u8; 32],
) -> Result<(keep_bitcoin::frost_psbt::FrostWallet, keep_bitcoin::Network)> {
    let latest = keep
        .get_wallet_descriptor(group_pubkey)?
        .ok_or_else(|| KeepError::KeyNotFound("no wallet descriptor for this group".into()))?;
    let network = crate::commands::bitcoin::parse_network(&latest.network)?;
    let own = match keep.frost_wallet_chaincode(group_pubkey) {
        Ok(own) => own,
        Err(KeepError::KeyNotFound(_)) => None,
        Err(e) => return Err(e),
    };
    let wallet = group_frost_wallet(
        *group_pubkey,
        &latest,
        &keep.list_wallet_descriptor_versions(group_pubkey)?,
        own.as_ref(),
        network,
    )?;
    Ok((wallet, network))
}

/// The group's wallet over its stored versions on `latest`'s network, spending
/// the BIP-86 outputs of every chain co-signers resolve
/// ([`keep_bitcoin::frost_psbt::group_wallet_chaincodes`]): each BIP-86
/// version's chaincode on any network, `own`, the chaincode stored with the
/// group's shares, and the legacy chain only while no stored version is BIP-86
/// and the shares carry none, so groups from before per-group chaincodes keep
/// spending it whatever their latest version is.
fn group_frost_wallet(
    group: [u8; 32],
    latest: &WalletDescriptor,
    versions: &[WalletDescriptor],
    own: Option<&[u8; 32]>,
    network: keep_bitcoin::Network,
) -> Result<keep_bitcoin::frost_psbt::FrostWallet> {
    use keep_bitcoin::frost_psbt::{bip86_wallet_chaincode, group_wallet_chaincodes, FrostWallet};

    let version_error = |version: u32, e: keep_bitcoin::BitcoinError| {
        KeepError::Runtime(format!("stored wallet descriptor version {version}: {e}"))
    };
    let chains = group_wallet_chaincodes(&group, versions, own)
        .map_err(|e| KeepError::Runtime(format!("stored wallet descriptors: {e}")))?;
    // A BIP-86 latest version must be on the wallet's first chain.
    let chaincode =
        bip86_wallet_chaincode(&group, &latest.external_descriptor, network).unwrap_or(chains[0]);
    let mut wallet = FrostWallet::new(group, chaincode, &latest.external_descriptor, network)
        .map_err(|e| version_error(latest.version, e))?;
    for d in versions
        .iter()
        .filter(|d| d.network == latest.network && d.version != latest.version)
    {
        wallet
            .add_older(&d.external_descriptor)
            .map_err(|e| version_error(d.version, e))?;
    }
    let chain_error = |e: keep_bitcoin::BitcoinError| {
        KeepError::Runtime(format!("stored wallet descriptors: {e}"))
    };
    for chain in chains.iter() {
        wallet.add_chain(*chain, network).map_err(chain_error)?;
    }
    // Each chain a version stored for another network is on keeps that
    // network's full origins readable. A version whose network does not parse
    // was skipped above with a warning.
    for d in versions.iter().filter(|d| d.network != latest.network) {
        let Ok(version_network) = keep_bitcoin::parse_network(&d.network) else {
            continue;
        };
        if let Some(chain) = bip86_wallet_chaincode(&group, &d.external_descriptor, version_network)
        {
            wallet
                .add_chain(chain, version_network)
                .map_err(chain_error)?;
        }
    }
    Ok(wallet)
}

pub fn cmd_wallet_list(out: &Output, path: &Path) -> Result<()> {
    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let descriptors = keep.list_wallet_descriptors()?;

    if descriptors.is_empty() {
        out.newline();
        out.info("No wallet descriptors found. Use 'keep wallet descriptor' to create one.");
        return Ok(());
    }

    out.table_header(&[("GROUP", 18), ("NETWORK", 10), ("DESCRIPTOR", 40)]);

    for desc in &descriptors {
        let group_short = hex::encode(&desc.group_pubkey[..8]);
        let ext = &desc.external_descriptor;
        let desc_display = match ext.get(..36) {
            Some(prefix) if ext.len() > 36 => format!("{prefix}..."),
            _ => ext.clone(),
        };
        out.table_row(&[
            (&format!("{group_short}..."), 18, false),
            (&desc.network, 10, false),
            (&desc_display, 40, true),
        ]);
    }

    out.newline();
    out.info(&format!("{} descriptor(s) total", descriptors.len()));

    Ok(())
}

pub fn cmd_wallet_show(out: &Output, path: &Path, group_hex: &str) -> Result<()> {
    let group_pubkey = parse_group_hex(group_hex)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let desc = keep
        .get_wallet_descriptor(&group_pubkey)?
        .ok_or_else(|| KeepError::KeyNotFound("no descriptor for this group".into()))?;

    out.newline();
    out.header("Wallet Descriptor");
    out.field("Group", &hex::encode(desc.group_pubkey));
    out.field("Network", &desc.network);
    let created_human = i64::try_from(desc.created_at)
        .ok()
        .and_then(|t| chrono::DateTime::<chrono::Utc>::from_timestamp(t, 0))
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("epoch {}", desc.created_at));
    out.field("Created", &created_human);
    out.newline();
    out.field("External (receive)", &desc.external_descriptor);
    out.newline();
    out.field("Internal (change)", &desc.internal_descriptor);

    Ok(())
}

pub fn cmd_wallet_export(
    out: &Output,
    path: &Path,
    group_hex: &str,
    format: &WalletExportFormat,
) -> Result<()> {
    let group_pubkey = parse_group_hex(group_hex)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let desc = keep
        .get_wallet_descriptor(&group_pubkey)?
        .ok_or_else(|| KeepError::KeyNotFound("no descriptor for this group".into()))?;

    match format {
        WalletExportFormat::Plain => {
            out.newline();
            out.header("Wallet Descriptor Export");
            out.newline();
            out.field("External (receive)", &desc.external_descriptor);
            out.newline();
            out.field("Internal (change)", &desc.internal_descriptor);
        }
        WalletExportFormat::Sparrow => {
            let is_mainnet = desc.network == "bitcoin" || desc.network == "mainnet";
            let network_str = if is_mainnet { "mainnet" } else { &desc.network };
            let group_short = hex::encode(&desc.group_pubkey[..8]);
            let coin_type = if is_mainnet { 0 } else { 1 };

            // keystore.type = "bip39" is required for Sparrow watch-only import
            // compatibility; Sparrow rejects unknown keystore types
            let json = serde_json::json!({
                "name": format!("frost-{group_short}"),
                "network": network_str,
                "keystore": {
                    "type": "bip39",
                    "derivation": format!("m/86'/{coin_type}'/0'"),
                },
                "outputDescriptor": desc.external_descriptor,
                "changeDescriptor": desc.internal_descriptor,
            });

            let json_str = serde_json::to_string_pretty(&json)
                .map_err(|e| KeepError::Runtime(e.to_string()))?;

            out.newline();
            out.header("Sparrow Wallet Export");
            out.newline();
            out.info(&json_str);
        }
    }

    Ok(())
}

pub fn cmd_wallet_descriptor(
    out: &Output,
    path: &Path,
    group_hex: &str,
    network: &str,
    allow_address_reuse: bool,
    legacy_chaincode: bool,
) -> Result<()> {
    let group_pubkey = parse_group_hex(group_hex)?;
    let net = crate::commands::bitcoin::parse_network(network)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let legacy = keep_core::frost_bip32::legacy_chaincode(&group_pubkey);
    let (chaincode, held) = match keep.frost_wallet_chaincode(&group_pubkey) {
        Ok(Some(own)) if legacy_chaincode && own != legacy => {
            return Err(KeepError::InvalidInput(
                "--legacy-chaincode was passed, but this group's stored shares carry their own \
                 wallet chaincode"
                    .into(),
            ))
        }
        Ok(own) => (own.unwrap_or(legacy), Some(own)),
        Err(KeepError::KeyNotFound(_)) if legacy_chaincode => {
            let versions = keep.list_wallet_descriptor_versions(&group_pubkey)?;
            if keep_core::frost_bip32::versions_wallet_chaincode(&group_pubkey, &versions)?
                .is_some_and(|chain| chain.is_some())
            {
                return Err(KeepError::InvalidInput(
                    "--legacy-chaincode was passed, but this group's stored wallet descriptor is \
                     on its own wallet chaincode. Delete it with `keep wallet delete --group \
                     <group>` before deriving the legacy wallet."
                        .into(),
                ));
            }
            (legacy, None)
        }
        Err(KeepError::KeyNotFound(_)) => {
            return Err(KeepError::KeyNotFound(
                "No share of this group is stored, so its wallet chaincode is unknown. For a \
                 group created with --legacy-chaincode, pass --legacy-chaincode to derive its \
                 wallet from the group's public key."
                    .into(),
            ))
        }
        Err(e) => return Err(e),
    };
    let export =
        keep_bitcoin::DescriptorExport::from_frost_wallet(&group_pubkey, &chaincode, None, net)
            .map_err(|e| KeepError::Runtime(e.to_string()))?;

    let internal = export
        .internal_descriptor()
        .map_err(|e| KeepError::Runtime(e.to_string()))?;

    if internal == export.descriptor && !allow_address_reuse {
        return Err(KeepError::InvalidInput(
            "simple FROST-key descriptor has identical external (receive) and internal (change) outputs; the wallet would reuse the same address for every receive and every change output. Pass --allow-address-reuse to accept this for single-address use cases, or use `keep wallet propose` with a recovery tier for a wallet with proper external/internal split.".into(),
        ));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let canonical_network = net.to_string();

    // A version of this chain on this network is this wallet already, and is
    // left as it is, since a later version's predecessor hash names it and it
    // may hold the only record of a chain. Any other stored version is kept
    // and this one written after it, as a policy wallet cannot be derived
    // again and an older chain still holds funds.
    let versions = keep.list_wallet_descriptor_versions(&group_pubkey)?;
    let kept = versions
        .iter()
        .filter(|d| {
            d.network == canonical_network
                && keep_core::frost_bip32::bip86_wallet_chaincode(
                    &group_pubkey,
                    &d.external_descriptor,
                    &d.network,
                ) == Some(chaincode)
        })
        .max_by_key(|d| d.version);
    if let Some(row) = kept {
        if keep_core::frost_bip32::check_version_pair(row).is_err() {
            return Err(KeepError::InvalidInput(format!(
                "version {} of the wallet descriptor of group {} has its change descriptor on \
                 another wallet chain than its receive descriptor. Nothing was changed.",
                row.version,
                hex::encode(group_pubkey)
            )));
        }
        match held {
            Some(own) => {
                keep_core::frost_bip32::check_held_share_versions(&group_pubkey, &versions, own)?
            }
            None => keep_core::frost_bip32::check_version_pairs(&group_pubkey, &versions)?,
        }
    } else {
        let (version, previous_descriptor_hash) = match versions.iter().max_by_key(|d| d.version) {
            Some(latest) => (
                latest.version.checked_add(1).ok_or_else(|| {
                    KeepError::InvalidInput(
                        "the wallet descriptor version is at its maximum".into(),
                    )
                })?,
                Some(latest.canonical_hash()),
            ),
            None => (INITIAL_DESCRIPTOR_VERSION, None),
        };
        keep.store_wallet_descriptor(&WalletDescriptor {
            group_pubkey,
            external_descriptor: export.descriptor.clone(),
            internal_descriptor: internal.clone(),
            network: canonical_network.clone(),
            created_at: now,
            device_registrations: Vec::new(),
            policy_hash: [0u8; 32],
            version,
            previous_descriptor_hash,
            policy: None,
        })?;
    }

    out.newline();
    match kept {
        Some(row) => out.success(&format!(
            "This wallet is already stored as version {} and is left unchanged.",
            row.version
        )),
        None => out.success("Wallet descriptor created and stored!"),
    }
    out.field("Group", &hex::encode(group_pubkey));
    out.field("Network", &canonical_network);
    out.field("Fingerprint", &export.fingerprint);
    let (external, internal) = match kept {
        Some(row) => (&row.external_descriptor, &row.internal_descriptor),
        None => (&export.descriptor, &internal),
    };
    out.newline();
    out.field("External (receive)", external);
    out.newline();
    if !internal.is_empty() {
        out.field("Internal (change)", internal);
    } else if external.contains('<') {
        out.field(
            "Internal (change)",
            "the change branch of the receive descriptor",
        );
    } else {
        out.field(
            "Internal (change)",
            "none: this stored version has no change descriptor",
        );
    }
    if internal == external {
        out.newline();
        out.warn(
            "Single-chain descriptor: every receive and every change output lands on the same address. Address reuse weakens on-chain privacy.",
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_wallet_register(
    out: &Output,
    path: &Path,
    group: &str,
    device_uri: &str,
    name: Option<&str>,
    show_token: bool,
    kind_arg: Option<&str>,
    fingerprint_arg: Option<&str>,
    firmware_version_arg: Option<&str>,
) -> Result<()> {
    debug!(group, device = %mask_secret(device_uri), "wallet register");

    // Validate ALL host-supplied flags up front, before any signer RPC or
    // local mutation. A bad flag combined with a successful device-side
    // register_wallet would leave the host and signer out of sync.
    let fingerprint_arg_bytes = match fingerprint_arg {
        Some(s) => Some(parse_fingerprint_hex(s)?),
        None => None,
    };
    if let Some(k) = kind_arg {
        keep_nip46::validate_metadata_field("--kind", k, 1, keep_nip46::MAX_DEVICE_KIND_LEN)?;
    }
    if let Some(fw) = firmware_version_arg {
        keep_nip46::validate_metadata_field(
            "--firmware-version",
            fw,
            0,
            keep_nip46::MAX_FIRMWARE_VERSION_LEN,
        )?;
    }

    let group_pubkey = parse_group_id(group)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let desc = keep
        .get_wallet_descriptor(&group_pubkey)?
        .ok_or_else(|| KeepError::KeyNotFound("no descriptor for this group".into()))?;

    let wallet_name = name
        .map(str::to_string)
        .unwrap_or_else(|| format!("keep-{}", hex::encode(&group_pubkey[..4])));
    if wallet_name.is_empty() {
        return Err(KeepError::InvalidInput(
            "wallet name must not be empty".into(),
        ));
    }
    if wallet_name.len() > keep_nip46::MAX_WALLET_NAME_LEN {
        return Err(KeepError::InvalidInput(format!(
            "wallet name exceeds {} bytes",
            keep_nip46::MAX_WALLET_NAME_LEN
        )));
    }

    let multipath = keep_bitcoin::multipath_from_external(&desc.external_descriptor)
        .map_err(|e| KeepError::Runtime(format!("build multipath descriptor: {e}")))?;
    if multipath.len() > keep_nip46::MAX_DESCRIPTOR_LEN {
        return Err(KeepError::InvalidInput(format!(
            "descriptor exceeds {} bytes",
            keep_nip46::MAX_DESCRIPTOR_LEN
        )));
    }

    out.newline();
    out.header("Register Wallet on Hardware Signer");
    out.field("Group", &hex::encode(group_pubkey));
    out.field("Network", &desc.network);
    out.field("Wallet name", &wallet_name);
    out.newline();

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;

    let register_outcome = rt.block_on(async {
        let spinner = out.spinner("Connecting to signer...");
        let client = crate::pinning::connect_signer(path, device_uri)
            .await
            .map_err(|e| KeepError::Runtime(format!("connect: {e}")))?;
        spinner.finish();
        let signer = client.signer_pubkey();

        let outcome = async {
            let spinner = out.spinner("Authenticating with signer...");
            client
                .connect()
                .await
                .map_err(|e| KeepError::Runtime(format!("handshake: {e}")))?;
            spinner.finish();

            // Best-effort device info probe; failure must not block registration.
            let spinner = out.spinner("Probing device info...");
            let device_info = match client.get_device_info().await {
                Ok(info) => Some(info),
                Err(e) => {
                    debug!("get_device_info failed (best-effort): {e}");
                    None
                }
            };
            spinner.finish();

            let spinner = out.spinner("Registering wallet on device (confirm on device)...");
            let response = client
                .register_wallet(&wallet_name, &multipath)
                .await
                .map_err(|e| KeepError::Runtime(format!("register_wallet: {e}")))?;
            spinner.finish();
            Ok::<_, KeepError>((response, device_info))
        }
        .await;

        client.disconnect().await;
        Ok::<_, KeepError>((signer, outcome?))
    });
    // Give nostr_sdk background tasks a chance to flush before we tear the
    // runtime down; avoids aborting in-flight disconnect cleanup.
    rt.shutdown_timeout(Duration::from_secs(2));

    let (signer_pubkey, (response, device_info)) = register_outcome?;

    let signer_bytes = signer_pubkey.to_bytes();
    let signer_hex = hex::encode(signer_bytes);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // CLI flags take precedence; fall back to the device-reported values.
    // Warn loudly when the operator overrides what the device reported, so the
    // mismatch is visible both interactively (out.warn) and in audit logs
    // (tracing::warn). Flag validation already happened up front.
    let device_kind = match (kind_arg, device_info.as_ref()) {
        (Some(k), Some(d)) if k != d.kind.as_str() => {
            out.warn(&format!(
                "--kind '{}' overrides device-reported '{}'",
                k,
                d.kind.as_str()
            ));
            tracing::warn!(
                signer = %signer_hex,
                user_kind = %k,
                device_kind = d.kind.as_str(),
                "--kind flag overrides device-reported kind",
            );
            Some(k.to_string())
        }
        (Some(k), _) => Some(k.to_string()),
        (None, Some(d)) => Some(d.kind.as_str().to_string()),
        (None, None) => None,
    };
    let fingerprint = match (fingerprint_arg_bytes, device_info.as_ref()) {
        (Some(fp), Some(d)) => {
            if let Some(dfp) = d.fingerprint_bytes() {
                if fp != dfp {
                    out.warn(&format!(
                        "--fingerprint {} overrides device-reported {}",
                        hex::encode(fp),
                        hex::encode(dfp),
                    ));
                    tracing::warn!(
                        signer = %signer_hex,
                        user_fingerprint = %hex::encode(fp),
                        device_fingerprint = %hex::encode(dfp),
                        "--fingerprint flag overrides device-reported fingerprint",
                    );
                }
            }
            Some(fp)
        }
        (Some(fp), None) => Some(fp),
        (None, Some(d)) => d.fingerprint_bytes(),
        (None, None) => None,
    };
    let firmware_version = match (firmware_version_arg, device_info.as_ref()) {
        (Some(fw), Some(d)) => {
            if let Some(dfw) = d.firmware_version.as_deref() {
                if fw != dfw {
                    out.warn(&format!(
                        "--firmware-version '{fw}' overrides device-reported '{dfw}'"
                    ));
                    tracing::warn!(
                        signer = %signer_hex,
                        user_firmware = %fw,
                        device_firmware = %dfw,
                        "--firmware-version flag overrides device-reported firmware",
                    );
                }
            }
            Some(fw.to_string())
        }
        (Some(fw), None) => Some(fw.to_string()),
        (None, Some(d)) => d.firmware_version.clone(),
        (None, None) => None,
    };

    // Surface the device-side outcome before attempting local persistence so an
    // operator knows registration already took effect on the signer if the
    // local save errors below. Re-running register is idempotent.
    out.success("Device accepted the wallet registration");
    out.field("Signer pubkey", &signer_hex);
    if device_info.is_some() {
        out.info("Device metadata below is self-reported by the signer and not cryptographically verified.");
    }
    if let Some(k) = device_kind.as_deref() {
        out.field("Device kind", k);
    }
    if let Some(fp) = fingerprint {
        out.field("Fingerprint", &hex::encode(fp));
    }
    if let Some(fw) = firmware_version.as_deref() {
        out.field("Firmware version", fw);
    }
    match response.hmac.as_deref() {
        Some(hmac) => out.field("Registration token", &format_token(hmac, show_token)),
        None => out.info("Device did not return a registration token."),
    }

    let token_status = if response.hmac.is_some() {
        "received"
    } else {
        "none"
    };
    keep.upsert_device_registration(
        &group_pubkey,
        keep_core::DeviceRegistration {
            signer_pubkey: signer_bytes,
            wallet_name: wallet_name.clone(),
            hmac: response.hmac.clone(),
            registered_at: now,
            device_kind,
            fingerprint,
            firmware_version,
        },
    )
    .map_err(|e| {
        KeepError::Other(format!(
            "device registration already succeeded on signer {signer_hex} (token: {token_status}) but saving to local descriptor failed: {e}; re-running register is safe"
        ))
    })?;

    out.info("Registration saved to wallet descriptor.");

    Ok(())
}

pub fn cmd_wallet_registrations(
    out: &Output,
    path: &Path,
    group: &str,
    show_token: bool,
) -> Result<()> {
    let group_pubkey = parse_group_id(group)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let desc = keep
        .get_wallet_descriptor(&group_pubkey)?
        .ok_or_else(|| KeepError::KeyNotFound("no descriptor for this group".into()))?;

    out.newline();
    out.header("Registered Hardware Signers");
    out.field("Group", &hex::encode(group_pubkey));

    if desc.device_registrations.is_empty() {
        out.info("No hardware signers have registered this wallet.");
        return Ok(());
    }

    for reg in &desc.device_registrations {
        out.newline();
        out.field("Signer pubkey", &hex::encode(reg.signer_pubkey));
        out.field("Wallet name", &reg.wallet_name);
        out.field("Registered at", &format_registered_at(reg.registered_at));
        if let Some(k) = reg.device_kind.as_deref() {
            out.field("Device kind", k);
        }
        if let Some(fp) = reg.fingerprint {
            out.field("Fingerprint", &hex::encode(fp));
        }
        if let Some(fw) = reg.firmware_version.as_deref() {
            out.field("Firmware version", fw);
        }
        if let Some(hmac) = reg.hmac.as_deref() {
            out.field("Registration token", &format_token(hmac, show_token));
        }
    }

    Ok(())
}

fn mask_secret(uri: &str) -> String {
    match url::Url::parse(uri) {
        Ok(mut parsed) => {
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| match k.as_ref() {
                    "secret" => (k.into_owned(), "***".into()),
                    // relay hostnames may include .onion or internal hosts we
                    // don't want echoed to logs; truncate to a short prefix.
                    "relay" => (k.into_owned(), truncate_relay_for_log(&v)),
                    _ => (k.into_owned(), v.into_owned()),
                })
                .collect();
            parsed.query_pairs_mut().clear();
            for (k, v) in pairs {
                parsed.query_pairs_mut().append_pair(&k, &v);
            }
            parsed.to_string()
        }
        Err(_) => "<invalid>".into(),
    }
}

fn truncate_relay_for_log(relay: &str) -> String {
    const PREFIX_LEN: usize = 16;
    if relay.len() <= PREFIX_LEN {
        return relay.to_string();
    }
    let prefix: String = relay.chars().take(PREFIX_LEN).collect();
    format!("{prefix}...")
}

fn parse_fingerprint_hex(s: &str) -> Result<[u8; 4]> {
    let trimmed = s.trim().trim_start_matches("0x").to_ascii_lowercase();
    if trimmed.len() != 8 {
        return Err(KeepError::InvalidInput(
            "fingerprint must be 8 hex characters (4 bytes)".into(),
        ));
    }
    let bytes = hex::decode(&trimmed)
        .map_err(|e| KeepError::InvalidInput(format!("invalid fingerprint hex: {e}")))?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| KeepError::InvalidInput("fingerprint must be 4 bytes".into()))?;
    if arr == [0u8; 4] {
        return Err(KeepError::InvalidInput(
            "fingerprint 00000000 is reserved by BIP32 for 'no parent'".into(),
        ));
    }
    Ok(arr)
}

fn format_token(hmac: &[u8], show_token: bool) -> String {
    if show_token {
        hex::encode(hmac)
    } else {
        format!(
            "[redacted; {} bytes] (use --show-token to reveal)",
            hmac.len()
        )
    }
}

fn format_registered_at(ts: u64) -> String {
    let signed = i64::try_from(ts).unwrap_or(i64::MAX);
    chrono::DateTime::<chrono::Utc>::from_timestamp(signed, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

pub fn cmd_wallet_delete(out: &Output, path: &Path, group_hex: &str) -> Result<()> {
    let group_pubkey = parse_group_hex(group_hex)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    keep.delete_wallet_descriptor(&group_pubkey)?;

    out.newline();
    out.success(&format!("Deleted wallet descriptor for group {group_hex}"));

    Ok(())
}

const BLOCKS_PER_MONTH: u32 = 144 * 30;
const BLOCKS_PER_YEAR: u32 = BLOCKS_PER_MONTH * 12;
const MAX_CSV_BLOCKS: u32 = 0xFFFF;

/// Parse a timelock expression and return the count in **months** (the unit
/// the FROST descriptor protocol uses, see `keep_frost_net::PolicyTier`).
///
/// Accepts `Nmo`, `Nmonth`, `Nmonths`, `Ny`, `Nyear`, `Nyears` (case-insensitive).
/// Sub-month units (days, weeks) are deliberately not accepted because the
/// stored protocol unit is months and we want to refuse, not round silently.
fn parse_timelock_to_months(spec: &str) -> Result<u32> {
    let normalized = spec.trim().to_ascii_lowercase();
    let (n_str, multiplier) = if let Some(n) = normalized
        .strip_suffix("months")
        .or_else(|| normalized.strip_suffix("month"))
        .or_else(|| normalized.strip_suffix("mo"))
    {
        (n, 1u32)
    } else if let Some(n) = normalized
        .strip_suffix("years")
        .or_else(|| normalized.strip_suffix("year"))
        .or_else(|| normalized.strip_suffix('y'))
    {
        (n, 12u32)
    } else {
        return Err(KeepError::InvalidInput(
            "Invalid timelock, use e.g. '6mo', '6months', '1y', '1year' (case-insensitive). Sub-month units are not supported by the descriptor protocol.".into(),
        ));
    };
    let n: u32 = n_str
        .trim()
        .parse()
        .map_err(|_| KeepError::InvalidInput(format!("Invalid timelock count: '{n_str}'")))?;
    if n == 0 {
        return Err(KeepError::InvalidInput(
            "Timelock must be at least 1 month".into(),
        ));
    }
    let months = n
        .checked_mul(multiplier)
        .ok_or_else(|| KeepError::InvalidInput(format!("Timelock '{spec}' overflows")))?;
    let blocks = months.checked_mul(BLOCKS_PER_MONTH).ok_or_else(|| {
        KeepError::InvalidInput(format!("Timelock '{spec}' overflows block count"))
    })?;
    if blocks > MAX_CSV_BLOCKS {
        return Err(KeepError::InvalidInput(format!(
            "Timelock '{spec}' ({blocks} blocks) exceeds Bitcoin CSV maximum ({MAX_CSV_BLOCKS} blocks, ~{} months)",
            MAX_CSV_BLOCKS / BLOCKS_PER_MONTH
        )));
    }
    Ok(months)
}

#[allow(dead_code)]
const _: () = {
    // Compile-time sanity check.
    assert!(BLOCKS_PER_YEAR == BLOCKS_PER_MONTH * 12);
};

fn parse_recovery_tier(spec: &str, total_shares: u16) -> Result<keep_frost_net::PolicyTier> {
    let parts: Vec<&str> = spec.split('@').collect();
    if parts.len() != 2 {
        return Err(KeepError::InvalidInput(
            "Recovery format: 'ThresholdOfKeys@TimelockMonths' e.g. '2of3@6mo'".into(),
        ));
    }

    let thresh_part = parts[0];
    let timelock_part = parts[1];

    let (of_spec, explicit_slots) = if let Some(bracket_start) = thresh_part.find('[') {
        let of_spec = &thresh_part[..bracket_start];
        let bracket_end = thresh_part.rfind(']').ok_or_else(|| {
            KeepError::InvalidInput("Missing closing ']' in bracket notation".into())
        })?;
        if bracket_end <= bracket_start {
            return Err(KeepError::InvalidInput(
                "Missing closing ']' in bracket notation".into(),
            ));
        }
        let bracket_content = &thresh_part[bracket_start + 1..bracket_end];
        let slots: Vec<keep_frost_net::KeySlot> = bracket_content
            .split(',')
            .map(|s| {
                let s = s.trim();
                if let Some(ext_data) = s.strip_prefix("ext:") {
                    let slash_pos = ext_data.rfind('/').ok_or_else(|| {
                        KeepError::InvalidInput("External key format: ext:XPUB/FINGERPRINT".into())
                    })?;
                    let xpub = &ext_data[..slash_pos];
                    let fingerprint = &ext_data[slash_pos + 1..];
                    if xpub.is_empty() || fingerprint.is_empty() {
                        return Err(KeepError::InvalidInput(
                            "External key xpub and fingerprint must not be empty".into(),
                        ));
                    }
                    Ok(keep_frost_net::KeySlot::External {
                        xpub: xpub.to_string(),
                        fingerprint: fingerprint.to_string(),
                    })
                } else {
                    let idx: u16 = s.parse().map_err(|_| {
                        KeepError::InvalidInput(format!(
                            "Invalid bracket entry '{s}': use a number or ext:XPUB/FINGERPRINT"
                        ))
                    })?;
                    Ok(keep_frost_net::KeySlot::Participant { share_index: idx })
                }
            })
            .collect::<Result<Vec<_>>>()?;
        (of_spec, Some(slots))
    } else {
        (thresh_part, None)
    };

    let of_parts: Vec<&str> = of_spec.split("of").collect();
    if of_parts.len() != 2 {
        return Err(KeepError::InvalidInput(
            "Threshold format: 'NofM' e.g. '2of3' or '2of3[1,3,5]'".into(),
        ));
    }

    let threshold: u32 = of_parts[0]
        .parse()
        .map_err(|_| KeepError::InvalidInput("Invalid threshold number".into()))?;
    let key_count: u16 = of_parts[1]
        .parse()
        .map_err(|_| KeepError::InvalidInput("Invalid key count".into()))?;

    if threshold == 0 || threshold > key_count as u32 {
        return Err(KeepError::InvalidInput(format!(
            "Threshold {threshold} must be between 1 and key count {key_count}"
        )));
    }

    if let Some(ref slots) = explicit_slots {
        if slots.len() != key_count as usize {
            return Err(KeepError::InvalidInput(format!(
                "Bracket list has {} entries but key count is {key_count}",
                slots.len()
            )));
        }
        let mut seen_keys = std::collections::HashSet::new();
        for slot in slots {
            match slot {
                keep_frost_net::KeySlot::Participant { share_index } => {
                    if *share_index < 1 || *share_index > total_shares {
                        return Err(KeepError::InvalidInput(format!(
                            "Participant index {share_index} must be between 1 and {total_shares}"
                        )));
                    }
                    if !seen_keys.insert(format!("p:{share_index}")) {
                        return Err(KeepError::InvalidInput(format!(
                            "Duplicate participant index {share_index} in brackets"
                        )));
                    }
                }
                keep_frost_net::KeySlot::External { xpub, fingerprint } => {
                    if !seen_keys.insert(format!("e:{xpub}/{fingerprint}")) {
                        return Err(KeepError::InvalidInput(format!(
                            "Duplicate external key {fingerprint} in brackets"
                        )));
                    }
                }
            }
        }
    } else if key_count > total_shares {
        return Err(KeepError::InvalidInput(format!(
            "Key count {key_count} exceeds total shares {total_shares}"
        )));
    }

    let timelock_months = parse_timelock_to_months(timelock_part)?;

    let key_slots: Vec<keep_frost_net::KeySlot> = explicit_slots.unwrap_or_else(|| {
        (1..=key_count)
            .map(|i| keep_frost_net::KeySlot::Participant { share_index: i })
            .collect()
    });

    Ok(keep_frost_net::PolicyTier {
        threshold,
        key_slots,
        timelock_months,
    })
}

fn parse_recovery_policy(
    specs: &[String],
    total_shares: u16,
) -> Result<keep_frost_net::WalletPolicy> {
    let mut tiers: Vec<keep_frost_net::PolicyTier> = specs
        .iter()
        .map(|spec| parse_recovery_tier(spec, total_shares))
        .collect::<Result<Vec<_>>>()?;

    tiers.sort_by_key(|t| t.timelock_months);

    for w in tiers.windows(2) {
        if w[1].timelock_months == w[0].timelock_months {
            return Err(KeepError::InvalidInput(format!(
                "Duplicate timelock: {}mo appears in multiple recovery tiers",
                w[0].timelock_months
            )));
        }
    }

    Ok(keep_frost_net::WalletPolicy {
        recovery_tiers: tiers,
        version: INITIAL_DESCRIPTOR_VERSION,
    })
}

pub(crate) fn parse_group_id(group: &str) -> Result<[u8; 32]> {
    if group.starts_with("npub") {
        keep_core::keys::npub_to_bytes(group)
    } else {
        parse_group_hex(group)
    }
}

/// #426: refuse to start a fresh propose session over an existing finalized
/// descriptor unless the operator explicitly opted in via `--force` paired
/// with a matching `--replacing-version`. Silently overwriting would break
/// the wallet's address generation.
///
/// A `wallet propose` always finalizes an [`INITIAL_DESCRIPTOR_VERSION`]
/// descriptor, and storage returns the highest version per group, so this
/// gate only permits replacing an initial (version 1) descriptor: a forced
/// re-propose over a migrated (version > 1) descriptor would write a v1 row
/// that the stored higher version shadows, i.e. a silent no-op.
///
/// Returns the canonical hash of the descriptor being replaced (`None` when
/// no descriptor exists yet) so the caller can re-assert it is unchanged
/// under the same lock that performs the store.
fn require_replaceable_descriptor(
    keep: &Keep,
    group_display: &str,
    group_pubkey: &[u8; 32],
    force: bool,
    replacing_version: Option<u32>,
) -> Result<Option<[u8; 32]>> {
    let Some(existing) = keep.get_wallet_descriptor(group_pubkey)? else {
        return Ok(None);
    };
    let existing_hash = existing.canonical_hash();
    if existing.version != INITIAL_DESCRIPTOR_VERSION {
        return Err(KeepError::InvalidInput(format!(
            "group {group_display} has a migrated wallet descriptor (version {ver}, \
             hash {hash}); `wallet propose` only replaces an initial (version {init}) \
             descriptor and cannot overwrite a migrated one. See #426 for the policy rationale.",
            ver = existing.version,
            init = INITIAL_DESCRIPTOR_VERSION,
            hash = hex::encode(existing_hash)
        )));
    }
    if !force {
        return Err(KeepError::InvalidInput(format!(
            "a finalized wallet descriptor already exists for group {group_display} \
             (version {ver}, hash {hash}); refusing to overwrite. \
             To intentionally replace it, re-run with `--force --replacing-version {ver}`. \
             See #426 for the policy rationale.",
            ver = existing.version,
            hash = hex::encode(existing_hash)
        )));
    }
    let claimed = replacing_version.ok_or_else(|| {
        KeepError::InvalidInput(
            "--force requires --replacing-version <N> matching the stored version (see #426)"
                .into(),
        )
    })?;
    if claimed != existing.version {
        return Err(KeepError::InvalidInput(format!(
            "--replacing-version {claimed} does not match the stored version {existing}; \
             re-run with `--replacing-version {existing}` if you really intended to replace \
             the current descriptor (hash {hash}, see #426).",
            existing = existing.version,
            hash = hex::encode(existing_hash)
        )));
    }
    tracing::warn!(
        group = %hex::encode(group_pubkey),
        replacing_version = existing.version,
        replacing_hash = %hex::encode(existing_hash),
        "wallet propose --force confirmed: replacing existing descriptor"
    );
    Ok(Some(existing_hash))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_wallet_propose(
    out: &Output,
    path: &Path,
    group: &str,
    network: &str,
    relay: &str,
    share_index: Option<u16>,
    recovery: &[String],
    timeout_secs: Option<u64>,
    force: bool,
    replacing_version: Option<u32>,
) -> Result<()> {
    debug!(group, network, relay, share = ?share_index, timeout = ?timeout_secs, force, replacing_version, "wallet propose");

    if let Some(t) = timeout_secs {
        if t == 0 || t > keep_frost_net::DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS {
            return Err(KeepError::InvalidInput(format!(
                "timeout must be between 1 and {} seconds",
                keep_frost_net::DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS
            )));
        }
    }

    if !keep_frost_net::VALID_NETWORKS.contains(&network) {
        return Err(KeepError::InvalidInput(format!(
            "Invalid network '{network}' (valid: {})",
            keep_frost_net::VALID_NETWORKS.join(", ")
        )));
    }

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let group_pubkey = parse_group_id(group)?;

    let replacing_hash =
        require_replaceable_descriptor(&keep, group, &group_pubkey, force, replacing_version)?;

    let share = match share_index {
        Some(idx) => keep.frost_get_share_by_index(&group_pubkey, idx)?,
        None => keep.frost_get_share(&group_pubkey)?,
    };
    let total_shares = share.metadata.total_shares;

    let policy = parse_recovery_policy(recovery, total_shares)?;
    let policy_json = serde_json::to_value(&policy)
        .map_err(|e| KeepError::Runtime(format!("serialize policy: {e}")))?;

    out.newline();
    out.header("Wallet Descriptor Proposal");
    out.field("Group", &hex::encode(group_pubkey));
    out.field("Network", network);
    out.field("Relay", relay);
    for spec in recovery {
        out.field("Recovery", spec);
    }
    out.newline();

    let contributor_indices = keep_frost_net::participant_indices(&policy);
    let our_index = share.metadata.identifier;
    let we_contribute = contributor_indices.contains(&our_index);
    let remaining_contributions = if we_contribute {
        contributor_indices.len().saturating_sub(1)
    } else {
        contributor_indices.len()
    };

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;

    let keep = Arc::new(Mutex::new(keep));

    rt.block_on(async {
        let node = crate::pinning::connect_node(path, share, vec![relay.to_string()]).await?;
        let node = node.with_descriptor_lookup(Arc::new(descriptor_lookup_for(keep.clone())));
        let node = std::sync::Arc::new(node);

        let (xpub, fingerprint) = node
            .derive_account_xpub(network)
            .map_err(|e| KeepError::Frost(e.to_string()))?;

        out.field("Our xpub", &xpub);
        out.field("Our fingerprint", &fingerprint);
        out.newline();

        node.announce()
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;

        let spinner = out.spinner("Discovering peers...");

        let mut event_rx = node.subscribe();

        let node_handle = tokio::spawn({
            let node = node.clone();
            async move {
                if let Err(e) = node.run().await {
                    tracing::error!(error = %e, "FROST node error");
                }
            }
        });

        tokio::time::sleep(Duration::from_secs(3)).await;
        spinner.finish();

        let online = node.online_peers();
        out.info(&format!("{online} peer(s) online"));
        if online == 0 {
            node_handle.abort();
            return Err(KeepError::Frost(
                "No peers online. Run 'keep frost network serve' on other devices first.".into(),
            ));
        }
        out.newline();

        let spinner = out.spinner("Sending descriptor proposal...");
        let session_id = node
            .request_descriptor_with_timeout(policy, network, &xpub, &fingerprint, timeout_secs)
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;
        spinner.finish();

        out.field("Session", &hex::encode(&session_id[..8]));
        out.newline();

        macro_rules! handle_nack {
            ($spinner:expr, $sid:expr, $share_index:expr, $reason:expr) => {{
                $spinner.finish();
                node.cancel_descriptor_session(&$sid);
                node_handle.abort();
                return Err(KeepError::Frost(format!(
                    "Peer {} rejected descriptor: {}",
                    $share_index, $reason
                )));
            }};
        }

        if remaining_contributions > 0 {
            let spinner = out.spinner(&format!(
                "Waiting for contributions (0/{remaining_contributions})..."
            ));
            let effective_timeout = timeout_secs.unwrap_or(keep_frost_net::DESCRIPTOR_SESSION_TIMEOUT_SECS);
            let timeout = Duration::from_secs(effective_timeout);
            let deadline = tokio::time::Instant::now() + timeout;

            let mut received = 0usize;
            let mut ready = false;
            while tokio::time::Instant::now() < deadline {
                let remaining = deadline - tokio::time::Instant::now();
                match tokio::time::timeout(remaining, event_rx.recv()).await {
                    Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorContributed {
                        session_id: sid,
                        share_index,
                    })) if sid == session_id => {
                        received += 1;
                        out.info(&format!(
                            "  Share {share_index} contributed ({received}/{remaining_contributions})"
                        ));
                    }
                    Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorReady { session_id: sid }))
                        if sid == session_id =>
                    {
                        ready = true;
                        break;
                    }
                    Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorNacked {
                        session_id: sid,
                        share_index,
                        reason,
                    })) if sid == session_id => {
                        handle_nack!(spinner, sid, share_index, reason);
                    }
                    Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorFailed {
                        session_id: sid,
                        error,
                    })) if sid == session_id => {
                        spinner.finish();
                        node.cancel_descriptor_session(&session_id);
                        node_handle.abort();
                        return Err(KeepError::Frost(format!(
                            "Descriptor session failed: {error}"
                        )));
                    }
                    Ok(Err(_)) => break,
                    Err(_) => break,
                    _ => {}
                }
            }
            spinner.finish();

            if !ready {
                node.cancel_descriptor_session(&session_id);
                node_handle.abort();
                return Err(KeepError::Frost(
                    "Timed out waiting for all contributions".into(),
                ));
            }
        }

        out.success("All contributions received!");
        out.newline();

        let spinner = out.spinner("Finalizing descriptor...");
        node.build_and_finalize_descriptor(session_id)
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;
        spinner.finish();

        let spinner = out.spinner("Waiting for ACKs...");
        let default_ack = keep_frost_net::DESCRIPTOR_ACK_TIMEOUT_SECS;
        let ack_timeout = timeout_secs
            .map(|t| t.clamp(default_ack, default_ack * 4))
            .unwrap_or(default_ack);
        let ack_deadline = tokio::time::Instant::now() + Duration::from_secs(ack_timeout);

        let mut external_descriptor = String::new();
        let mut internal_descriptor = String::new();
        let mut finalized_policy_hash = [0u8; 32];
        let mut complete = false;

        while tokio::time::Instant::now() < ack_deadline {
            let remaining = ack_deadline - tokio::time::Instant::now();
            match tokio::time::timeout(remaining, event_rx.recv()).await {
                Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorComplete {
                    session_id: sid,
                    external_descriptor: ext,
                    internal_descriptor: int,
                    policy_hash,
                    ..
                })) if sid == session_id => {
                    external_descriptor = ext;
                    internal_descriptor = int;
                    finalized_policy_hash = policy_hash;
                    complete = true;
                    break;
                }
                Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorNacked {
                    session_id: sid,
                    share_index,
                    reason,
                })) if sid == session_id => {
                    handle_nack!(spinner, sid, share_index, reason);
                }
                Ok(Ok(keep_frost_net::KfpNodeEvent::DescriptorFailed {
                    session_id: sid,
                    error,
                })) if sid == session_id => {
                    spinner.finish();
                    node.cancel_descriptor_session(&session_id);
                    node_handle.abort();
                    return Err(KeepError::Frost(format!(
                        "Descriptor finalization failed: {error}"
                    )));
                }
                Ok(Err(_)) => break,
                Err(_) => break,
                _ => {}
            }
        }
        spinner.finish();
        node_handle.abort();

        if !complete {
            node.cancel_descriptor_session(&session_id);
            return Err(KeepError::Frost(
                "Timed out waiting for descriptor ACKs".into(),
            ));
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let descriptor = WalletDescriptor {
            group_pubkey,
            external_descriptor,
            internal_descriptor,
            network: network.to_string(),
            created_at: now,
            device_registrations: Vec::new(),
            policy_hash: finalized_policy_hash,
            version: INITIAL_DESCRIPTOR_VERSION,
            previous_descriptor_hash: None,
            policy: Some(policy_json),
        };

        let guard = keep
            .lock()
            .map_err(|_| KeepError::Runtime("Keep mutex poisoned".into()))?;
        // TOCTOU defense-in-depth: the gate validated `--replacing-version`
        // against storage at session start, but the store happens only after a
        // full coordination round. Re-assert under the store lock that storage
        // still holds exactly the descriptor we confirmed replacing (or still
        // holds none). Single-vault-open already prevents concurrent writers;
        // this guarantees a confirmed replace can never destroy a descriptor
        // the operator never saw. See #426.
        let current_hash = guard
            .get_wallet_descriptor(&group_pubkey)?
            .map(|d| d.canonical_hash());
        if current_hash != replacing_hash {
            return Err(KeepError::InvalidInput(
                "the stored wallet descriptor for this group changed since the propose \
                 began; aborting to avoid overwriting an unconfirmed descriptor. Re-run \
                 `wallet propose` to re-confirm against the current descriptor (see #426)."
                    .into(),
            ));
        }
        guard.store_wallet_descriptor(&descriptor)?;

        out.newline();
        out.success("Wallet descriptor coordinated and stored!");
        out.newline();
        out.field("External (receive)", &descriptor.external_descriptor);
        out.newline();
        out.field("Internal (change)", &descriptor.internal_descriptor);

        Ok::<_, KeepError>(())
    })?;

    Ok(())
}

fn parse_announced_xpub(s: &str) -> Result<keep_frost_net::AnnouncedXpub> {
    let err_msg = "Expected format: 'xpub.../fingerprint' or 'xpub.../fingerprint/label'";
    let is_fingerprint = |s: &str| s.len() == 8 && s.chars().all(|c| c.is_ascii_hexdigit());

    let last_slash = s
        .rfind('/')
        .ok_or_else(|| KeepError::InvalidInput(err_msg.into()))?;
    let (before_last, after_last) = (&s[..last_slash], &s[last_slash + 1..]);

    let (xpub, fingerprint, label) = if is_fingerprint(after_last) {
        (before_last.to_string(), after_last.to_string(), None)
    } else {
        let second_last = before_last
            .rfind('/')
            .ok_or_else(|| KeepError::InvalidInput(err_msg.into()))?;
        let fp = &before_last[second_last + 1..];
        if !is_fingerprint(fp) {
            return Err(KeepError::InvalidInput(
                "fingerprint must be exactly 8 hex characters".into(),
            ));
        }
        (
            before_last[..second_last].to_string(),
            fp.to_string(),
            Some(after_last.to_string()),
        )
    };

    if xpub.len() < keep_frost_net::MIN_XPUB_LENGTH {
        return Err(KeepError::InvalidInput(err_msg.into()));
    }
    if !keep_frost_net::VALID_XPUB_PREFIXES
        .iter()
        .any(|p| xpub.starts_with(p))
    {
        return Err(KeepError::InvalidInput(format!(
            "xpub must start with one of: {}",
            keep_frost_net::VALID_XPUB_PREFIXES.join(", ")
        )));
    }
    Ok(keep_frost_net::AnnouncedXpub {
        xpub,
        fingerprint,
        label,
    })
}

pub fn cmd_wallet_announce_keys(
    out: &Output,
    path: &Path,
    group: &str,
    relay: &str,
    share_index: Option<u16>,
    xpub_args: &[String],
) -> Result<()> {
    debug!(group, relay, share = ?share_index, "wallet announce-keys");

    let recovery_xpubs: Vec<keep_frost_net::AnnouncedXpub> = xpub_args
        .iter()
        .map(|s| parse_announced_xpub(s))
        .collect::<Result<Vec<_>>>()?;

    if recovery_xpubs.is_empty() {
        return Err(KeepError::InvalidInput(
            "At least one recovery xpub is required for announce".into(),
        ));
    }

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let group_pubkey = parse_group_id(group)?;

    let share = match share_index {
        Some(idx) => keep.frost_get_share_by_index(&group_pubkey, idx)?,
        None => keep.frost_get_share(&group_pubkey)?,
    };

    // Snapshot the (non-secret) descriptor set while unlocked, then lock the vault so the
    // master key is zeroized before the coordination wait instead of lingering for the
    // whole session. This command only READS descriptors during the wait (single-vault-open
    // rules out a concurrent writer), so the snapshot is equivalent. See keep-1ij5 / keep-0tdx.
    let descriptor_snapshot = std::sync::Arc::new(keep.list_all_wallet_descriptor_versions()?);
    keep.lock();
    drop(keep);

    out.newline();
    out.header("Announce Recovery Keys");
    out.field("Group", &hex::encode(group_pubkey));
    out.field("Relay", relay);
    for xpub in &recovery_xpubs {
        let label = xpub.label.as_deref().unwrap_or("(none)");
        let prefix: String = xpub.xpub.chars().take(12).collect();
        out.field("Xpub", &format!("{prefix}.../{}/{label}", xpub.fingerprint));
    }
    out.newline();

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;

    rt.block_on(async {
        let node = crate::pinning::connect_node(path, share, vec![relay.to_string()]).await?;
        let node =
            node.with_descriptor_lookup(Arc::new(keep_frost_net::KeepDescriptorLookup::new({
                let snapshot = descriptor_snapshot.clone();
                move || Some((*snapshot).clone())
            })));
        let node = std::sync::Arc::new(node);

        node.announce()
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;

        let mut event_rx = node.subscribe();

        let node_handle = tokio::spawn({
            let node = node.clone();
            async move {
                if let Err(e) = node.run().await {
                    tracing::error!(error = %e, "FROST node error");
                }
            }
        });

        let spinner = out.spinner("Discovering peers...");
        tokio::time::sleep(Duration::from_secs(3)).await;
        spinner.finish();

        let online = node.online_peers();
        out.info(&format!("{online} peer(s) online"));
        if online == 0 {
            node_handle.abort();
            return Err(KeepError::Frost(
                "No peers online. Run 'keep frost network serve' on other devices first.".into(),
            ));
        }

        let spinner = out.spinner("Announcing recovery xpubs...");
        node.announce_xpubs(recovery_xpubs.clone())
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;
        spinner.finish();
        out.success(&format!(
            "Announced {} recovery xpub(s)",
            recovery_xpubs.len()
        ));

        const ANNOUNCE_LISTEN_TIMEOUT: Duration = Duration::from_secs(15);
        let spinner = out.spinner("Listening for peer announcements...");
        let deadline = tokio::time::Instant::now() + ANNOUNCE_LISTEN_TIMEOUT;

        while tokio::time::Instant::now() < deadline {
            let remaining = deadline - tokio::time::Instant::now();
            match tokio::time::timeout(remaining, event_rx.recv()).await {
                Ok(Ok(keep_frost_net::KfpNodeEvent::XpubAnnounced {
                    share_index,
                    recovery_xpubs: xpubs,
                })) => {
                    out.info(&format!(
                        "  Share {} announced {} recovery xpub(s)",
                        share_index,
                        xpubs.len()
                    ));
                }
                Ok(Err(_)) => break,
                Err(_) => break,
                _ => {}
            }
        }
        spinner.finish();
        node_handle.abort();

        out.newline();
        out.success("Done! Recovery xpubs exchanged.");
        Ok::<_, KeepError>(())
    })?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_wallet_spend(
    out: &Output,
    path: &Path,
    group: &str,
    recovery_tier: u32,
    psbt_file: &Path,
    fee: u64,
    threshold: u32,
    signer_share: &[u16],
    signer_fingerprint: &[String],
    share_index: Option<u16>,
    relay: &str,
    timeout_secs: Option<u64>,
) -> Result<()> {
    debug!(group, recovery_tier, relay, timeout = ?timeout_secs, "wallet spend");

    // Spend flows unlock the vault for the session's full duration. Cap the
    // per-invocation max at 15 minutes to bound exposure even though the
    // protocol layer permits longer sessions.
    const SPEND_TIMEOUT_MAX_SECS: u64 = 900;
    if let Some(t) = timeout_secs {
        if t == 0 || t > SPEND_TIMEOUT_MAX_SECS {
            return Err(KeepError::InvalidInput(format!(
                "timeout must be between 1 and {SPEND_TIMEOUT_MAX_SECS} seconds"
            )));
        }
    }

    if signer_share.is_empty() && signer_fingerprint.is_empty() {
        return Err(KeepError::InvalidInput(
            "must specify at least one --signer-share or --signer-fingerprint".into(),
        ));
    }
    if threshold == 0 {
        return Err(KeepError::InvalidInput(
            "--threshold must be non-zero".into(),
        ));
    }

    let mut seen_shares = std::collections::HashSet::new();
    let mut signer_share_dedup: Vec<u16> = Vec::with_capacity(signer_share.len());
    for idx in signer_share {
        if !seen_shares.insert(*idx) {
            return Err(KeepError::InvalidInput(format!(
                "duplicate --signer-share: {idx}"
            )));
        }
        signer_share_dedup.push(*idx);
    }

    let mut seen_fps = std::collections::HashSet::new();
    let mut signer_fingerprint_dedup: Vec<String> = Vec::with_capacity(signer_fingerprint.len());
    for fp in signer_fingerprint {
        if fp.len() != 8 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(KeepError::InvalidInput(format!(
                "--signer-fingerprint '{fp}' must be 8 hex characters"
            )));
        }
        let lower = fp.to_ascii_lowercase();
        if !seen_fps.insert(lower.clone()) {
            return Err(KeepError::InvalidInput(format!(
                "duplicate --signer-fingerprint: {lower}"
            )));
        }
        signer_fingerprint_dedup.push(lower);
    }
    let signer_fingerprint = signer_fingerprint_dedup;

    let signer_share: &[u16] = &signer_share_dedup;
    let total_signers = signer_share.len() + signer_fingerprint.len();
    if (threshold as usize) > total_signers {
        return Err(KeepError::InvalidInput(format!(
            "--threshold {threshold} exceeds total signers {total_signers}"
        )));
    }

    let group_pubkey = parse_group_id(group)?;

    let psbt_bytes = read_psbt_file(psbt_file)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let descriptor = keep
        .get_wallet_descriptor(&group_pubkey)?
        .ok_or_else(|| KeepError::KeyNotFound("no wallet descriptor for this group".into()))?;

    if descriptor.policy_hash == [0u8; 32] {
        return Err(KeepError::InvalidInput(
            "descriptor has placeholder policy_hash; coordinate via `keep wallet propose` before spending".into(),
        ));
    }

    let descriptor_hash = descriptor.canonical_hash();

    let share = match share_index {
        Some(idx) => keep.frost_get_share_by_index(&group_pubkey, idx)?,
        None => keep.frost_get_share(&group_pubkey)?,
    };

    // Snapshot the (non-secret) descriptor set while unlocked, then lock the vault so the
    // master key is zeroized before the coordination wait instead of lingering in memory
    // for the whole session. Spend only READS descriptors and single-vault-open rules out
    // a concurrent writer, so the snapshot is equivalent to the live lookup for the
    // session's bounded lifetime. The FROST signing share stays resident in the node (it
    // is needed for transport ECDH throughout, and is zeroized on drop). See keep-1ij5.
    let descriptor_snapshot = std::sync::Arc::new(keep.list_all_wallet_descriptor_versions()?);
    keep.lock();
    drop(keep);

    out.newline();
    out.header("WDC Recovery Spend Proposal");
    out.field("Group", &hex::encode(group_pubkey));
    out.field("Network", &descriptor.network);
    out.field("Recovery tier", &recovery_tier.to_string());
    out.field("PSBT bytes", &psbt_bytes.len().to_string());
    out.field("Fee (display)", &format!("{fee} sats"));
    out.field(
        "Expected signers",
        &format!(
            "{} share(s) + {} external",
            signer_share.len(),
            signer_fingerprint.len()
        ),
    );
    out.field("Required threshold", &threshold.to_string());
    out.field("Relay", relay);
    out.newline();

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;

    rt.block_on(async {
        let node = crate::pinning::connect_node(path, share, vec![relay.to_string()]).await?;
        let node = node.with_descriptor_lookup(Arc::new(keep_frost_net::KeepDescriptorLookup::new(
            {
                let snapshot = descriptor_snapshot.clone();
                move || Some((*snapshot).clone())
            },
        )));
        let node = std::sync::Arc::new(node);

        node.announce()
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;

        let spinner = out.spinner("Discovering peers...");
        let node_handle = tokio::spawn({
            let node = node.clone();
            async move {
                if let Err(e) = node.run().await {
                    tracing::error!(error = %e, "FROST node error");
                }
            }
        });

        tokio::time::sleep(Duration::from_secs(3)).await;
        spinner.finish();

        let online = node.online_peers();
        out.info(&format!("{online} peer(s) online"));
        if online == 0 {
            node_handle.abort();
            return Err(KeepError::Frost(
                "No peers online. Start 'keep frost network serve' on the recovery key holders' devices first.".into(),
            ));
        }

        let mut event_rx = node.subscribe();

        let spinner = out.spinner("Sending PSBT proposal...");
        let session_id = node
            .request_psbt_spend(
                descriptor_hash,
                recovery_tier,
                psbt_bytes,
                fee,
                threshold,
                signer_share.to_vec(),
                signer_fingerprint.clone(),
                Vec::new(),
                Vec::new(),
                timeout_secs,
            )
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;
        spinner.finish();

        out.field("Session", &hex::encode(&session_id[..8]));
        out.newline();
        out.info("PSBT coordination proposed. Waiting for signatures and finalization...");

        let wait_deadline = timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(keep_frost_net::PSBT_SESSION_TIMEOUT_SECS));
        let wait_spinner = out.spinner("Waiting for PSBT coordination...");
        enum WaitOutcome {
            Finalized(Option<[u8; 32]>),
            Aborted(String),
            LocalAbort(&'static str),
        }
        let outcome: WaitOutcome = async {
            let deadline = tokio::time::Instant::now() + wait_deadline;
            loop {
                let remaining = match deadline.checked_duration_since(tokio::time::Instant::now()) {
                    Some(r) => r,
                    None => {
                        return WaitOutcome::LocalAbort(
                            "Timed out waiting for PSBT coordination to complete",
                        );
                    }
                };
                match tokio::time::timeout(remaining, event_rx.recv()).await {
                    Ok(Ok(keep_frost_net::KfpNodeEvent::PsbtFinalized {
                        session_id: sid,
                        txid,
                    })) if sid == session_id => {
                        return WaitOutcome::Finalized(txid);
                    }
                    Ok(Ok(keep_frost_net::KfpNodeEvent::PsbtAborted {
                        session_id: sid,
                        reason,
                    })) if sid == session_id => {
                        return WaitOutcome::Aborted(reason);
                    }
                    Ok(Ok(keep_frost_net::KfpNodeEvent::PsbtSignatureReceived {
                        session_id: sid,
                        signature_count,
                        threshold,
                        ..
                    })) if sid == session_id => {
                        tracing::info!(
                            session = %hex::encode(&sid[..8]),
                            signature_count,
                            threshold,
                            "Received PSBT signature"
                        );
                    }
                    Ok(Err(_)) => {
                        return WaitOutcome::LocalAbort(
                            "Event channel closed before PSBT finalized",
                        );
                    }
                    Err(_) => {
                        return WaitOutcome::LocalAbort(
                            "Timed out waiting for PSBT coordination to complete",
                        );
                    }
                    _ => {}
                }
            }
        }
        .await;
        wait_spinner.finish();

        let result: Result<Option<[u8; 32]>> = match outcome {
            WaitOutcome::Finalized(txid) => Ok(txid),
            WaitOutcome::Aborted(reason) => {
                Err(KeepError::Frost(format!("PSBT session aborted: {reason}")))
            }
            WaitOutcome::LocalAbort(reason) => {
                if let Err(e) = node.abort_psbt_session(session_id, reason).await {
                    tracing::warn!(
                        session = %hex::encode(&session_id[..8]),
                        error = %e,
                        "Failed to notify peers of PSBT abort"
                    );
                }
                Err(KeepError::Frost(reason.to_string()))
            }
        };

        node_handle.abort();
        match result {
            Ok(Some(txid)) => {
                out.success("PSBT finalized");
                out.field("Txid", &hex::encode(txid));
            }
            Ok(None) => {
                out.success("PSBT finalized (no final tx attached)");
            }
            Err(e) => return Err(e),
        }
        Ok::<_, KeepError>(())
    })?;

    Ok(())
}

/// Parse a `--signer-bunker fp:bunker://...` argument into `(fingerprint, uri)`.
fn parse_signer_bunker(spec: &str) -> Result<(String, String)> {
    let (fp, uri) = spec.split_once(':').ok_or_else(|| {
        KeepError::InvalidInput(
            "--signer-bunker expects 'fingerprint:bunker://...' (8 hex fingerprint, colon, URI)"
                .into(),
        )
    })?;
    let fp = fp.trim().to_ascii_lowercase();
    if fp.len() != 8 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(KeepError::InvalidInput(format!(
            "--signer-bunker fingerprint '{fp}' must be 8 hex characters"
        )));
    }
    let uri = uri.trim().to_string();
    if !uri.starts_with("bunker://") {
        return Err(KeepError::InvalidInput(
            "--signer-bunker URI must start with bunker://".into(),
        ));
    }
    Ok((fp, uri))
}

/// Parse a session id hex string (32 bytes / 64 hex chars).
fn parse_session_id(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s)
        .map_err(|e| KeepError::InvalidInput(format!("invalid session id hex: {e}")))?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        KeepError::InvalidInput(format!(
            "session id must be exactly 32 bytes, got {}",
            v.len()
        ))
    })
}

/// Execute the full responder approval chain for a single PSBT session: load
/// the descriptor, verify the policy integrity, verify the PSBT is bound to
/// the recovery tier we expect, derive the local x-only pubkey, build the
/// script-spend sighash for every input, request a Schnorr signature per
/// input from the NIP-46 signer at `bunker_uri`, merge the signatures (with
/// signature verification on each merge), and contribute the PSBT back to
/// the initiator.
///
/// `expected_psbt_hash`, when `Some`, must equal `sha256(proposal_psbt)`
/// captured at the time the operator approved the session; mismatches abort
/// the approval. This closes the preview/sign decoupling window where the
/// proposer could swap the PSBT between review and sign.
#[allow(clippy::too_many_arguments)]
async fn approve_psbt_session(
    out: &Output,
    vault: &Path,
    descriptors: Arc<Vec<WalletDescriptor>>,
    node: Arc<keep_frost_net::KfpNode>,
    session_id: [u8; 32],
    group_pubkey: [u8; 32],
    local_fp: String,
    bunker_uri: zeroize::Zeroizing<String>,
    expected_psbt_hash: Option<[u8; 32]>,
) -> Result<()> {
    let (initiator_pubkey, session_descriptor_hash, tier_index) = node
        .psbt_session_routing(&session_id)
        .ok_or_else(|| KeepError::Frost("unknown PSBT session id".into()))?;
    let psbt_bytes = node
        .psbt_session_proposal_psbt(&session_id)
        .ok_or_else(|| KeepError::Frost("session has no proposal PSBT".into()))?;

    if let Some(expected) = expected_psbt_hash {
        use sha2::{Digest, Sha256};
        let recomputed: [u8; 32] = Sha256::digest(&psbt_bytes).into();
        if recomputed != expected {
            return Err(KeepError::Frost(
                "PSBT hash changed between preview and sign; aborting".into(),
            ));
        }
    }

    // Resolve the descriptor the session was coordinated against by its
    // canonical hash, not the current tip. A migration sweep is keyed on the
    // OLD descriptor hash while the NEW (successor) descriptor is already the
    // tip, so loading the tip would both reject the sweep here and authorize
    // the spend under the wrong policy/keys. All spend-side checks below
    // (policy, xpub, network, input bindings) derive from this descriptor.
    // Fail closed if no persisted version matches.
    let descriptor = descriptors
        .iter()
        .find(|d| d.group_pubkey == group_pubkey && d.canonical_hash() == session_descriptor_hash)
        .cloned()
        .ok_or_else(|| {
            KeepError::Frost(
                "no persisted descriptor matches the PSBT session descriptor_hash".into(),
            )
        })?;
    let policy_json = descriptor.policy.clone().ok_or_else(|| {
        KeepError::InvalidInput(
            "persisted descriptor has no WalletPolicy; cannot derive recovery tier metadata".into(),
        )
    })?;

    let policy = keep_frost_net::load_verified_wallet_policy(&policy_json, &descriptor.policy_hash)
        .map_err(KeepError::InvalidInput)?;
    let xpub_str = keep_frost_net::find_local_external_xpub_in_tier(&policy, tier_index, &local_fp)
        .map_err(KeepError::InvalidInput)?;
    let network = <keep_bitcoin::Network as std::str::FromStr>::from_str(&descriptor.network)
        .map_err(|e| KeepError::InvalidInput(format!("invalid network: {e}")))?;
    let xonly_bytes = keep_bitcoin::xpub_to_x_only(&xpub_str, network)
        .map_err(|e| KeepError::InvalidInput(format!("xpub_to_x_only: {e}")))?;
    let xonly = keep_bitcoin::bitcoin::XOnlyPublicKey::from_slice(&xonly_bytes)
        .map_err(|e| KeepError::InvalidInput(format!("xonly_pubkey decode: {e}")))?;

    let mut psbt = keep_bitcoin::bitcoin::psbt::Psbt::deserialize(&psbt_bytes)
        .map_err(|e| KeepError::InvalidInput(format!("decode PSBT: {e}")))?;
    if psbt.inputs.is_empty() {
        return Err(KeepError::InvalidInput("PSBT has no inputs to sign".into()));
    }

    // Verify every input upfront so the responder only forwards sighashes for
    // outputs it actually controls; fail closed before contacting the bunker.
    let sighashes = keep_bitcoin::verify_all_script_spend_input_bindings(&psbt, &xonly_bytes)
        .map_err(|e| KeepError::InvalidInput(format!("PSBT binding verification failed: {e}")))?;

    // #414 responder-side destination validation: if the session is keyed on
    // an OLD descriptor whose successor (NEW descriptor) is persisted in this
    // vault, the proposal must be an automated migration sweep and the PSBT
    // must have exactly one output paying the NEW descriptor's address. The
    // helper fails CLOSED (store unavailable / ambiguous lineage / mismatch)
    // because the proposer-side re-derivation in
    // `request_descriptor_migration_sweep` is not a security boundary.
    node.validate_migration_sweep_destination(&session_descriptor_hash, &psbt.unsigned_tx)
        .map_err(KeepError::Frost)?;

    // #502 responder-side prevout amount validation: BIP-341 sighashes commit
    // to every input's prevout amount, so an understated `witness_utxo.value`
    // produces a signature that bypasses every fee cap the responder computed
    // against the (lied about) claim. Refuse without an authoritative check.
    // Operators configure the chain view via `KEEP_CHAIN_URL` (esplora /
    // mempool.space compatible endpoint). The check is REQUIRED on the
    // recovery-sign path because that is where the fee-caps live; a
    // missing endpoint refuses closed rather than proceeding blind.
    let chain = keep_bitcoin::esplora_chain_view_from_env(None).map_err(KeepError::InvalidInput)?;
    // `approve_psbt_session` is async and awaited under `rt.block_on` on a
    // multi-thread runtime, concurrently with the spawned FROST node task.
    // block_in_place moves the blocking HTTP validation off the async driver
    // thread so it does not stall the runtime while the request is in flight.
    tokio::task::block_in_place(|| {
        keep_bitcoin::validate_prevout_amounts_against_chain(&psbt, &chain)
    })
    .map_err(KeepError::Frost)?;

    // Display every destination (address + amount) and require explicit
    // operator confirmation before signing. The input-binding check above only
    // proves we control the spent UTXOs; it says nothing about where the funds
    // go. Without this gate a malicious initiator could propose a spend that
    // sweeps a recovered UTXO to an attacker address and the signer would sign
    // it blindly (the bunker only ever sees an opaque sighash). Fail closed if
    // outputs cannot be decoded.
    use keep_bitcoin::bitcoin::Address;
    let mut total_out: u64 = 0;
    out.newline();
    out.header(&format!(
        "Recovery spend destinations (tier {}, {} input(s))",
        tier_index,
        sighashes.len()
    ));
    if psbt.unsigned_tx.output.is_empty() {
        return Err(KeepError::InvalidInput(
            "PSBT has no outputs to confirm; refusing to sign".into(),
        ));
    }
    for (i, o) in psbt.unsigned_tx.output.iter().enumerate() {
        let dest = match Address::from_script(&o.script_pubkey, network) {
            Ok(addr) => addr.to_string(),
            Err(_) => format!("script:{}", hex::encode(o.script_pubkey.as_bytes())),
        };
        let sats = o.value.to_sat();
        total_out = total_out.checked_add(sats).ok_or_else(|| {
            KeepError::InvalidInput("PSBT output total overflows; refusing to sign".into())
        })?;
        out.field(&format!("Output {i}"), &format!("{dest}  ({sats} sats)"));
    }
    // Inputs on the recovery path always carry witness_utxo (enforced by the
    // binding verification above), so the fee is computable and worth showing.
    let total_in: Option<u64> = psbt.inputs.iter().try_fold(0u64, |acc, inp| {
        inp.witness_utxo
            .as_ref()
            .and_then(|t| acc.checked_add(t.value.to_sat()))
    });
    if let Some(fee) = total_in.and_then(|i| i.checked_sub(total_out)) {
        out.field("Fee", &format!("{fee} sats"));
    }
    out.newline();

    if !get_confirm("Sign this recovery spend?")? {
        return Err(KeepError::InvalidInput(
            "operator declined PSBT approval".into(),
        ));
    }

    out.info(&format!(
        "Approving session {} (tier {}, {} input(s)) via signer {}",
        hex::encode(&session_id[..8]),
        tier_index,
        sighashes.len(),
        local_fp
    ));

    let client = crate::pinning::connect_signer(vault, &bunker_uri)
        .await
        .map_err(|e| KeepError::Frost(format!("NIP-46 connect: {e}")))?;
    let signed_outcome = async {
        client
            .connect()
            .await
            .map_err(|e| format!("NIP-46 handshake: {e}"))?;
        for sh in &sighashes {
            let leaf_hash_bytes: [u8; 32] = {
                use keep_bitcoin::bitcoin::hashes::Hash as _;
                sh.leaf_hash.to_byte_array()
            };
            let sig = client
                .sign_tap_script(
                    &sh.sighash,
                    &xonly_bytes,
                    &leaf_hash_bytes,
                    sh.script.as_bytes(),
                    &descriptor.external_descriptor,
                )
                .await
                .map_err(|e| format!("sign_tap_script: {e}"))?;
            keep_bitcoin::merge_tap_script_sig(
                &mut psbt,
                sh.input_index,
                xonly,
                sh.leaf_hash,
                &sh.sighash,
                sig,
            )
            .map_err(|e| format!("merge sig: {e}"))?;
        }
        Ok::<(), String>(())
    }
    .await;
    client.disconnect().await;
    signed_outcome.map_err(KeepError::Frost)?;

    let merged = psbt.serialize();
    node.contribute_psbt_signature(
        session_id,
        &initiator_pubkey,
        keep_frost_net::SignerId::Fingerprint(local_fp.clone()),
        merged,
    )
    .await
    .map_err(|e| KeepError::Frost(format!("contribute_psbt_signature: {e}")))?;

    out.success(&format!(
        "Submitted signature for session {}",
        hex::encode(&session_id[..8])
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_wallet_approve_psbt(
    out: &Output,
    path: &Path,
    group: &str,
    session_hex: &str,
    signer_bunker: &[String],
    share_index: Option<u16>,
    relay: &str,
    timeout_secs: u32,
) -> Result<()> {
    debug!(
        group,
        session_hex, relay, timeout_secs, "wallet approve-psbt"
    );

    let max_timeout = keep_frost_net::DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS;
    if timeout_secs == 0 || u64::from(timeout_secs) > max_timeout {
        return Err(KeepError::InvalidInput(format!(
            "--timeout must be between 1 and {max_timeout} seconds"
        )));
    }

    if signer_bunker.is_empty() {
        return Err(KeepError::InvalidInput(
            "at least one --signer-bunker fp:bunker:// is required".into(),
        ));
    }

    // Bunker URIs may embed single-use connect secrets; keep them in
    // Zeroizing<String> end-to-end and never format them into log/output.
    let mut registry_entries: Vec<(String, zeroize::Zeroizing<String>)> =
        Vec::with_capacity(signer_bunker.len());
    for spec in signer_bunker {
        let (fp, uri) = parse_signer_bunker(spec)?;
        registry_entries.push((fp, zeroize::Zeroizing::new(uri)));
    }
    let mut seen_fps = std::collections::HashSet::new();
    for (fp, _) in &registry_entries {
        if !seen_fps.insert(fp.clone()) {
            return Err(KeepError::InvalidInput(format!(
                "duplicate --signer-bunker fingerprint: {fp}"
            )));
        }
    }

    let session_id = parse_session_id(session_hex)?;
    let group_pubkey = parse_group_id(group)?;

    let mut keep = Keep::open(path)?;
    let password = get_password("Enter password")?;

    let spinner = out.spinner("Unlocking vault...");
    keep.unlock(password.expose_secret())?;
    spinner.finish();

    let share = match share_index {
        Some(idx) => keep.frost_get_share_by_index(&group_pubkey, idx)?,
        None => keep.frost_get_share(&group_pubkey)?,
    };

    // Snapshot the (non-secret) descriptor set while unlocked, then lock the vault so the
    // master key is zeroized before the coordination wait. Approval only READS descriptors
    // during the wait (signing runs via the NIP-46 bunker, not the vault). See keep-0tdx.
    let descriptor_snapshot = std::sync::Arc::new(keep.list_all_wallet_descriptor_versions()?);
    keep.lock();
    drop(keep);

    out.newline();
    out.header("WDC Recovery Spend Approval");
    out.field("Group", &hex::encode(group_pubkey));
    out.field("Session", &hex::encode(&session_id[..8]));
    out.field(
        "Local signers",
        &registry_entries
            .iter()
            .map(|(fp, _)| fp.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    );
    out.field("Relay", relay);
    out.newline();

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;
    rt.block_on(async {
        let registry = Arc::new(keep_frost_net::InMemoryRecoverySignerRegistry::new());
        for (fp, uri) in &registry_entries {
            registry.insert(fp, format!("signer-{fp}"), uri.clone());
        }

        let node = crate::pinning::connect_node(path, share, vec![relay.to_string()]).await?;
        let node = node.with_descriptor_lookup(Arc::new(keep_frost_net::KeepDescriptorLookup::new(
            {
                let snapshot = descriptor_snapshot.clone();
                move || Some((*snapshot).clone())
            },
        )));
        let node = node.with_recovery_signer_registry(registry.clone());
        let node = Arc::new(node);

        node.announce()
            .await
            .map_err(|e| KeepError::Frost(e.to_string()))?;

        let mut event_rx = node.subscribe();
        let node_handle = tokio::spawn({
            let node = node.clone();
            async move {
                if let Err(e) = node.run().await {
                    tracing::error!(error = %e, "FROST node error");
                }
            }
        });

        let proposal_wait_timeout: Duration = Duration::from_secs(timeout_secs as u64);
        const POST_APPROVAL_DRAIN: Duration = Duration::from_secs(2);
        let target_sid = session_id;
        let spinner = out.spinner("Waiting for proposal...");
        let deadline = tokio::time::Instant::now() + proposal_wait_timeout;
        let mut approved = false;
        while tokio::time::Instant::now() < deadline {
            let remaining = deadline - tokio::time::Instant::now();
            match tokio::time::timeout(remaining, event_rx.recv()).await {
                Ok(Ok(keep_frost_net::KfpNodeEvent::PsbtSignatureNeeded {
                    session_id, ..
                })) if session_id == target_sid => {
                    spinner.finish();
                    // Capture the PSBT hash NOW (before any user/operator
                    // review window) and pass it through to approve so that
                    // a swap by the proposer between snapshot and sign is
                    // detected and aborted.
                    let expected_hash = node.psbt_session_proposal_psbt(&session_id).map(|bytes| {
                        use sha2::{Digest, Sha256};
                        let h: [u8; 32] = Sha256::digest(&bytes).into();
                        h
                    });
                    let expected_fps = node
                        .psbt_session_expected_fingerprints(&session_id)
                        .unwrap_or_default();
                    let match_idx = registry_entries.iter().position(|(fp, _)| {
                        expected_fps
                            .iter()
                            .any(|e| e.eq_ignore_ascii_case(fp))
                    });
                    let idx = match match_idx {
                        Some(i) => i,
                        None => {
                            node_handle.abort();
                            return Err(KeepError::InvalidInput(format!(
                                "no --signer-bunker fingerprint matches an expected external signer for session {}",
                                hex::encode(&session_id[..8])
                            )));
                        }
                    };
                    let fp = registry_entries[idx].0.clone();
                    let bunker = registry_entries[idx].1.clone();
                    approve_psbt_session(
                        out,
                        path,
                        descriptor_snapshot.clone(),
                        node.clone(),
                        session_id,
                        group_pubkey,
                        fp,
                        bunker,
                        expected_hash,
                    )
                    .await?;
                    approved = true;
                    break;
                }
                Ok(Err(_)) => break,
                Err(_) => break,
                _ => {}
            }
        }
        if !approved {
            node_handle.abort();
            return Err(KeepError::Frost(format!(
                "did not receive PsbtSignatureNeeded for session {} within {}s. Common causes: (a) the initiator's `wallet spend` is not running or not connected to this relay; (b) the session id is mistyped; (c) the relay is dropping kind 21130 events. Re-run with --timeout to wait longer or verify the session id with the initiator.",
                hex::encode(&target_sid[..8]),
                proposal_wait_timeout.as_secs()
            )));
        }
        tokio::time::sleep(POST_APPROVAL_DRAIN).await;
        node_handle.abort();
        Ok::<_, KeepError>(())
    })?;

    Ok(())
}

fn read_psbt_file(path: &Path) -> Result<Vec<u8>> {
    // Cap file size before touching it so a hostile caller cannot exhaust
    // memory by pointing at a huge file. The `* 2` budget accounts for
    // base64-encoded PSBTs, which inflate the raw size by ~4/3.
    const MAX_PSBT_FILE_BYTES: u64 = (keep_frost_net::MAX_PSBT_SIZE as u64) * 2;
    let meta = std::fs::metadata(path)
        .map_err(|e| KeepError::InvalidInput(format!("cannot stat PSBT file: {e}")))?;
    if meta.len() > MAX_PSBT_FILE_BYTES {
        return Err(KeepError::InvalidInput(format!(
            "PSBT file is {} bytes, exceeds maximum {MAX_PSBT_FILE_BYTES}",
            meta.len()
        )));
    }
    let raw = std::fs::read(path)
        .map_err(|e| KeepError::InvalidInput(format!("cannot read PSBT file: {e}")))?;
    // Accept either raw PSBT binary (prefix "psbt\xff") or base64-encoded text.
    if raw.starts_with(b"psbt\xff") {
        if raw.len() > keep_frost_net::MAX_PSBT_SIZE {
            return Err(KeepError::InvalidInput(format!(
                "PSBT is {} bytes, exceeds maximum {}",
                raw.len(),
                keep_frost_net::MAX_PSBT_SIZE
            )));
        }
        return Ok(raw);
    }
    let text = String::from_utf8(raw.clone()).map_err(|_| {
        KeepError::InvalidInput("PSBT file is neither binary PSBT nor UTF-8".into())
    })?;
    use base64::{engine::general_purpose::STANDARD, Engine};
    let decoded = STANDARD
        .decode(text.trim())
        .map_err(|e| KeepError::InvalidInput(format!("cannot base64-decode PSBT: {e}")))?;
    if decoded.len() > keep_frost_net::MAX_PSBT_SIZE {
        return Err(KeepError::InvalidInput(format!(
            "decoded PSBT is {} bytes, exceeds maximum {}",
            decoded.len(),
            keep_frost_net::MAX_PSBT_SIZE
        )));
    }
    if !decoded.starts_with(b"psbt\xff") {
        return Err(KeepError::InvalidInput(
            "decoded PSBT does not start with the PSBT magic bytes".into(),
        ));
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sequential_tier() {
        let tier = parse_recovery_tier("2of3@6mo", 5).unwrap();
        assert_eq!(tier.threshold, 2);
        assert_eq!(tier.key_slots.len(), 3);
        assert_eq!(tier.timelock_months, 6);
        for (i, slot) in tier.key_slots.iter().enumerate() {
            match slot {
                keep_frost_net::KeySlot::Participant { share_index } => {
                    assert_eq!(*share_index, (i + 1) as u16);
                }
                _ => panic!("expected Participant"),
            }
        }
    }

    #[test]
    fn test_parse_explicit_indices() {
        let tier = parse_recovery_tier("2of3[1,3,5]@6mo", 5).unwrap();
        assert_eq!(tier.threshold, 2);
        assert_eq!(tier.key_slots.len(), 3);
        let indices: Vec<u16> = tier
            .key_slots
            .iter()
            .map(|s| match s {
                keep_frost_net::KeySlot::Participant { share_index } => *share_index,
                _ => panic!("expected Participant"),
            })
            .collect();
        assert_eq!(indices, vec![1, 3, 5]);
    }

    #[test]
    fn test_parse_external_key() {
        let tier = parse_recovery_tier("2of3[1,2,ext:xpub6TEST/abcd1234]@6mo", 5).unwrap();
        assert_eq!(tier.threshold, 2);
        assert_eq!(tier.key_slots.len(), 3);
        match &tier.key_slots[2] {
            keep_frost_net::KeySlot::External { xpub, fingerprint } => {
                assert_eq!(xpub, "xpub6TEST");
                assert_eq!(fingerprint, "abcd1234");
            }
            _ => panic!("expected External"),
        }
    }

    #[test]
    fn test_parse_external_key_with_derivation_path() {
        let tier = parse_recovery_tier(
            "1of2[1,ext:[deadbeef/48h/0h/0h/2h]xpub6ABC123/deadbeef]@3mo",
            5,
        )
        .unwrap();
        match &tier.key_slots[0] {
            keep_frost_net::KeySlot::Participant { share_index } => {
                assert_eq!(*share_index, 1);
            }
            _ => panic!("expected Participant"),
        }
        match &tier.key_slots[1] {
            keep_frost_net::KeySlot::External { xpub, fingerprint } => {
                assert_eq!(xpub, "[deadbeef/48h/0h/0h/2h]xpub6ABC123");
                assert_eq!(fingerprint, "deadbeef");
            }
            _ => panic!("expected External"),
        }
    }

    #[test]
    fn test_parse_bracket_count_mismatch() {
        let err = parse_recovery_tier("2of3[1,2]@6mo", 5);
        assert!(err.is_err());
        assert!(err
            .unwrap_err()
            .to_string()
            .contains("2 entries but key count is 3"));
    }

    #[test]
    fn test_parse_duplicate_index() {
        let err = parse_recovery_tier("2of3[1,1,2]@6mo", 5);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("Duplicate"));
    }

    #[test]
    fn test_parse_index_out_of_range() {
        let err = parse_recovery_tier("2of3[1,2,10]@6mo", 5);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("between 1 and 5"));
    }

    #[test]
    fn test_parse_invalid_external_key_format() {
        let err = parse_recovery_tier("1of1[ext:noslash]@6mo", 5);
        assert!(err.is_err());
        assert!(err
            .unwrap_err()
            .to_string()
            .contains("ext:XPUB/FINGERPRINT"));
    }

    #[test]
    fn test_parse_missing_closing_bracket() {
        let err = parse_recovery_tier("2of3[1,3,5@6mo", 5);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("Missing closing ']'"));
    }

    #[test]
    fn test_parse_duplicate_external_key() {
        let err = parse_recovery_tier("2of2[ext:xpub6TEST/abcd1234,ext:xpub6TEST/abcd1234]@6mo", 5);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("Duplicate external"));
    }

    #[test]
    fn test_parse_policy_duplicate_timelock() {
        let specs = vec!["2of3@6mo".to_string(), "1of2@6mo".to_string()];
        let err = parse_recovery_policy(&specs, 5);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("Duplicate timelock"));
    }

    #[test]
    fn test_mask_secret_hides_bunker_secret() {
        let uri = "bunker://aabbcc?relay=wss%3A%2F%2Frelay.example.com&secret=topsecret";
        let masked = mask_secret(uri);
        assert!(!masked.contains("topsecret"));
        assert!(masked.contains("secret=%2A%2A%2A") || masked.contains("secret=***"));
    }

    #[test]
    fn test_mask_secret_passthrough_invalid() {
        assert_eq!(mask_secret("not a url"), "<invalid>");
    }

    #[test]
    fn test_mask_secret_truncates_relay() {
        let uri = "bunker://aabbcc?relay=wss%3A%2F%2Fabcdefghijklmnop.onion%2Fpath&secret=x";
        let masked = mask_secret(uri);
        assert!(!masked.contains("abcdefghijklmnop.onion/path"));
        assert!(masked.contains("secret=%2A%2A%2A") || masked.contains("secret=***"));
    }

    #[test]
    fn test_format_registered_at_rfc3339() {
        let formatted = format_registered_at(0);
        assert_eq!(formatted, "1970-01-01T00:00:00+00:00");
    }

    fn vault_with_descriptor(version: u32) -> ([u8; 32], tempfile::TempDir, Keep) {
        use keep_core::wallet::WalletDescriptor;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut keep = Keep::create(&path, "test-password-1234").unwrap();
        keep.unlock("test-password-1234").unwrap();
        let group = [0x42u8; 32];
        let descriptor = WalletDescriptor {
            group_pubkey: group,
            external_descriptor: "tr(KEY/0/*)".into(),
            internal_descriptor: "tr(KEY/1/*)".into(),
            network: "signet".into(),
            created_at: 1_700_000_000,
            device_registrations: Vec::new(),
            policy_hash: [0x11; 32],
            version,
            previous_descriptor_hash: None,
            policy: None,
        };
        keep.store_wallet_descriptor(&descriptor).unwrap();
        (group, dir, keep)
    }

    #[test]
    fn no_existing_descriptor_passes_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut keep = Keep::create(&path, "test-password-1234").unwrap();
        keep.unlock("test-password-1234").unwrap();
        let group = [0x99u8; 32];

        // No descriptor stored: bare proposal must succeed with no hash to re-check.
        let replacing =
            require_replaceable_descriptor(&keep, "npub1...", &group, false, None).unwrap();
        assert_eq!(replacing, None);
    }

    #[test]
    fn existing_descriptor_refused_without_force() {
        let (group, _dir, keep) = vault_with_descriptor(1);
        let err = require_replaceable_descriptor(&keep, "npub1...", &group, false, None)
            .expect_err("must refuse silent overwrite");
        let msg = err.to_string();
        assert!(matches!(err, KeepError::InvalidInput(_)));
        assert!(msg.contains("already exists"), "got {msg}");
        assert!(msg.contains("--force"), "got {msg}");
        assert!(msg.contains("--replacing-version 1"), "got {msg}");
        assert!(msg.contains("#426"), "got {msg}");
    }

    #[test]
    fn force_without_replacing_version_refused() {
        // Clap's `requires` attribute enforces pairing at parse time, but the
        // gate logic must independently refuse so a direct caller can't reach
        // a half-confirmed state.
        let (group, _dir, keep) = vault_with_descriptor(1);
        let err = require_replaceable_descriptor(&keep, "npub1...", &group, true, None)
            .expect_err("--force without --replacing-version must fail");
        assert!(err.to_string().contains("requires --replacing-version"));
    }

    #[test]
    fn replacing_version_mismatch_refused() {
        let (group, _dir, keep) = vault_with_descriptor(1);
        let err = require_replaceable_descriptor(&keep, "npub1...", &group, true, Some(2))
            .expect_err("mismatched replacing-version must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("does not match the stored version 1"),
            "got {msg}"
        );
        assert!(msg.contains("--replacing-version 1"), "got {msg}");
    }

    #[test]
    fn replacing_version_matches_passes() {
        let (group, _dir, keep) = vault_with_descriptor(1);
        let existing = keep.get_wallet_descriptor(&group).unwrap().unwrap();
        // A confirmed replace returns the hash of the descriptor being replaced
        // so the caller can re-assert it under the store lock.
        let replacing =
            require_replaceable_descriptor(&keep, "npub1...", &group, true, Some(1)).unwrap();
        assert_eq!(replacing, Some(existing.canonical_hash()));
    }

    #[test]
    fn migrated_descriptor_refused_for_propose() {
        // A `wallet propose` always finalizes a v1 descriptor, which storage's
        // highest-version selection would shadow behind a migrated descriptor.
        // The gate must refuse outright rather than accept a silent no-op,
        // even with a matching --force --replacing-version.
        let (group, _dir, keep) = vault_with_descriptor(3);
        let err = require_replaceable_descriptor(&keep, "npub1...", &group, true, Some(3))
            .expect_err("propose must refuse to overwrite a migrated descriptor");
        let msg = err.to_string();
        assert!(matches!(err, KeepError::InvalidInput(_)));
        assert!(msg.contains("migrated wallet descriptor"), "got {msg}");
        assert!(msg.contains("version 3"), "got {msg}");
        assert!(msg.contains("#426"), "got {msg}");
    }

    // === #433: recovery-spec parser rejection coverage ===
    //
    // Pin the specific malformed inputs the WDC CLI smoke (#418) tested
    // manually so any future parser regression surfaces in CI rather than
    // in the next round of manual smoke. Each input exercises a distinct
    // rejection branch:
    //
    // - `xof3@1mo`           — non-numeric threshold
    // - `3of2@1mo`           — threshold > N
    // - `0of3@1mo`           — threshold zero
    // - `2of3@0mo`           — zero-month timelock
    // - `2of3`               — no `@<timelock>` separator
    //
    // All five MUST produce a clean error, not a panic or silent accept.

    #[test]
    fn test_parse_recovery_tier_rejects_non_numeric_threshold() {
        let err =
            parse_recovery_tier("xof3@1mo", 3).expect_err("non-numeric threshold must be refused");
        assert!(matches!(err, KeepError::InvalidInput(_)), "got {err:?}");
    }

    #[test]
    fn test_parse_recovery_tier_rejects_threshold_greater_than_n() {
        let err = parse_recovery_tier("3of2@1mo", 5).expect_err("threshold > N must be refused");
        assert!(matches!(err, KeepError::InvalidInput(_)), "got {err:?}");
    }

    #[test]
    fn test_parse_recovery_tier_rejects_zero_threshold() {
        let err = parse_recovery_tier("0of3@1mo", 5).expect_err("threshold of 0 must be refused");
        assert!(matches!(err, KeepError::InvalidInput(_)), "got {err:?}");
    }

    #[test]
    fn test_parse_recovery_tier_rejects_zero_month_timelock() {
        let err =
            parse_recovery_tier("2of3@0mo", 5).expect_err("zero-month timelock must be refused");
        assert!(matches!(err, KeepError::InvalidInput(_)), "got {err:?}");
    }

    #[test]
    fn test_parse_recovery_tier_rejects_missing_timelock_separator() {
        let err = parse_recovery_tier("2of3", 5)
            .expect_err("recovery-tier spec without `@<timelock>` must be refused");
        assert!(matches!(err, KeepError::InvalidInput(_)), "got {err:?}");
    }

    mod chains {
        use super::super::group_frost_wallet;
        use keep_bitcoin::bitcoin::bip32::{DerivationPath, Fingerprint};
        use keep_bitcoin::bitcoin::hashes::Hash;
        use keep_bitcoin::bitcoin::{
            absolute::LockTime, transaction::Version, Amount, OutPoint, Psbt, ScriptBuf, Sequence,
            Transaction, TxIn, TxOut, Txid, Witness, XOnlyPublicKey,
        };
        use keep_bitcoin::{DescriptorExport, Network};
        use keep_core::frost::taproot::{internal_key, TaprootTweak};
        use keep_core::frost_bip32::legacy_chaincode;
        use keep_core::wallet::WalletDescriptor;
        use std::str::FromStr;

        const OTHER: [u8; 32] = [7; 32];

        fn group() -> [u8; 32] {
            use keep_bitcoin::bitcoin::secp256k1::{Keypair, Secp256k1};
            Keypair::from_seckey_slice(&Secp256k1::new(), &[42; 32])
                .unwrap()
                .x_only_public_key()
                .0
                .serialize()
        }

        fn stored(v: u32, ext: String) -> WalletDescriptor {
            WalletDescriptor {
                group_pubkey: group(),
                internal_descriptor: ext.clone(),
                external_descriptor: ext,
                network: "regtest".into(),
                created_at: 0,
                device_registrations: Vec::new(),
                policy_hash: [0; 32],
                version: v,
                previous_descriptor_hash: None,
                policy: None,
            }
        }

        fn bip86(v: u32, chaincode: &[u8; 32]) -> WalletDescriptor {
            let export =
                DescriptorExport::from_frost_wallet(&group(), chaincode, None, Network::Regtest)
                    .unwrap();
            stored(v, export.descriptor)
        }

        /// A BIP-86 version on `chaincode` stored for signet.
        fn on_signet(v: u32, chaincode: &[u8; 32]) -> WalletDescriptor {
            on_network(v, chaincode, Network::Signet, "signet")
        }

        /// A BIP-86 version on `chaincode` stored for `network`, named `name`.
        fn on_network(
            v: u32,
            chaincode: &[u8; 32],
            network: Network,
            name: &str,
        ) -> WalletDescriptor {
            let export =
                DescriptorExport::from_frost_wallet(&group(), chaincode, None, network).unwrap();
            let mut d = stored(v, export.descriptor);
            d.network = name.into();
            d
        }

        fn recovery(v: u32) -> WalletDescriptor {
            stored(
                v,
                format!(
                    "tr({},pk({}))",
                    hex::encode(group()),
                    hex::encode(group_of(9))
                ),
            )
        }

        fn group_of(seed: u8) -> [u8; 32] {
            use keep_bitcoin::bitcoin::secp256k1::{Keypair, Secp256k1};
            Keypair::from_seckey_slice(&Secp256k1::new(), &[seed; 32])
                .unwrap()
                .x_only_public_key()
                .0
                .serialize()
        }

        /// A PSBT with one input at `/0/3` on each of `chaincodes`, each named
        /// by the origin path `origin`.
        fn psbt_named(chaincodes: &[[u8; 32]], origin: &str) -> Psbt {
            let g = group();
            let fp = Fingerprint::from_str(&DescriptorExport::pubkey_fingerprint(&g)).unwrap();
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: (0..chaincodes.len() as u32)
                    .map(|vout| TxIn {
                        previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), vout),
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    })
                    .collect(),
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new_op_return([]),
                }],
            };
            let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
            for (input, chaincode) in psbt.inputs.iter_mut().zip(chaincodes) {
                let key = internal_key(&g, chaincode, &[0, 3]).unwrap();
                let xonly = XOnlyPublicKey::from_slice(&key).unwrap();
                input.witness_utxo = Some(TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: TaprootTweak::default().script_pubkey(&key).unwrap(),
                });
                input.tap_key_origins.insert(
                    xonly,
                    (vec![], (fp, DerivationPath::from_str(origin).unwrap())),
                );
            }
            psbt
        }

        /// Which of an input on the legacy chain and one on [`OTHER`] the
        /// wallet built from `versions` (the last is the latest) signs.
        fn signable(versions: &[WalletDescriptor]) -> Vec<usize> {
            signable_named(versions, "0/3")
        }

        /// [`signable`], each input named by the origin path `origin`.
        fn signable_named(versions: &[WalletDescriptor], origin: &str) -> Vec<usize> {
            let wallet = group_frost_wallet(
                group(),
                versions.last().unwrap(),
                versions,
                None,
                Network::Regtest,
            )
            .unwrap();
            let (analysis, _) = wallet
                .analyze(&psbt_named(&[legacy_chaincode(&group()), OTHER], origin))
                .unwrap();
            analysis.signable_inputs
        }

        /// An input on a chain an older mainnet version is on is signed when
        /// named by that version's full origin, as by a bare one, while the
        /// latest version is on a test network. A full mainnet origin does not
        /// name an output on a chain only a test-network version is on.
        #[test]
        fn a_full_origin_from_an_older_network_is_read_for_its_chain() {
            let legacy = legacy_chaincode(&group());
            let versions = [
                on_network(1, &legacy, Network::Bitcoin, "bitcoin"),
                recovery(2),
            ];
            assert_eq!(signable(&versions), vec![0]);
            assert_eq!(signable_named(&versions, "86'/0'/0'/0/3"), vec![0]);
            assert_eq!(signable_named(&versions, "86'/1'/0'/0/3"), vec![0]);

            let versions = [
                on_network(1, &legacy, Network::Bitcoin, "bitcoin"),
                bip86(2, &OTHER),
            ];
            assert_eq!(signable(&versions), vec![0, 1]);
            assert_eq!(signable_named(&versions, "86'/0'/0'/0/3"), vec![0]);

            assert_eq!(
                signable_named(&[bip86(1, &legacy), recovery(2)], "86'/0'/0'/0/3"),
                Vec::<usize>::new()
            );
        }

        /// A version whose network does not parse is skipped and the chains of
        /// the rest stay signable. When it leaves no BIP-86 version, the
        /// chains are unavailable rather than the legacy one.
        #[test]
        fn a_version_on_an_unknown_network_is_skipped() {
            let legacy = legacy_chaincode(&group());
            let mut unknown = bip86(1, &OTHER);
            unknown.network = "nowhere".into();
            assert_eq!(signable(&[unknown.clone(), bip86(2, &legacy)]), vec![0]);
            let e = group_frost_wallet(
                group(),
                &recovery(2),
                &[unknown, recovery(2)],
                None,
                Network::Regtest,
            )
            .err()
            .unwrap()
            .to_string();
            assert!(e.contains("unavailable"), "{e}");
        }

        #[test]
        fn a_group_with_no_other_chaincode_stored_spends_the_legacy_chain() {
            assert_eq!(signable(&[recovery(1)]), vec![0]);
            assert_eq!(
                signable(&[bip86(1, &legacy_chaincode(&group())), recovery(2)]),
                vec![0]
            );
        }

        /// A group whose shares carry their own chaincode spends on it and
        /// never on the legacy chain without a stored version there.
        #[test]
        fn a_group_with_its_own_chaincode_does_not_spend_the_legacy_chain() {
            let own_signable = |versions: &[WalletDescriptor]| {
                let wallet = group_frost_wallet(
                    group(),
                    versions.last().unwrap(),
                    versions,
                    Some(&OTHER),
                    Network::Regtest,
                )
                .unwrap();
                let (analysis, _) = wallet
                    .analyze(&psbt_named(&[legacy_chaincode(&group()), OTHER], "0/3"))
                    .unwrap();
                analysis.signable_inputs
            };
            assert_eq!(own_signable(&[recovery(1)]), vec![1]);
            assert_eq!(
                own_signable(&[bip86(1, &legacy_chaincode(&group())), recovery(2)]),
                vec![0, 1]
            );
        }

        #[test]
        fn the_legacy_chain_needs_a_stored_version_once_another_chaincode_is_stored() {
            assert_eq!(signable(&[bip86(1, &OTHER), recovery(2)]), vec![1]);
            assert_eq!(signable(&[bip86(1, &OTHER)]), vec![1]);
            assert_eq!(
                signable(&[bip86(1, &legacy_chaincode(&group())), bip86(2, &OTHER)]),
                vec![0, 1]
            );
            assert_eq!(
                signable(&[
                    bip86(1, &OTHER),
                    bip86(2, &legacy_chaincode(&group())),
                    recovery(3)
                ]),
                vec![0, 1]
            );
        }

        /// Co-signers resolve a request's chain from the chains their stored
        /// versions give, so the wallet signs on exactly those chains: one it
        /// signs on that they do not know could not be signed over the network.
        #[test]
        fn the_wallet_signs_on_the_chains_co_signers_resolve() {
            let legacy = legacy_chaincode(&group());
            for versions in [
                vec![recovery(1)],
                vec![bip86(1, &legacy), recovery(2)],
                vec![bip86(1, &OTHER), recovery(2)],
                vec![bip86(1, &OTHER)],
                vec![bip86(1, &legacy), bip86(2, &OTHER)],
                vec![bip86(1, &OTHER), bip86(2, &legacy), recovery(3)],
                vec![bip86(1, &legacy), on_signet(2, &OTHER), recovery(3)],
                vec![on_signet(1, &OTHER), recovery(2)],
            ] {
                let resolved =
                    keep_bitcoin::frost_psbt::group_wallet_chaincodes(&group(), &versions, None)
                        .unwrap();
                let expected: Vec<usize> = [legacy, OTHER]
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| resolved.contains(c))
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(signable(&versions), expected, "{resolved:?}");
            }
        }
    }
}
