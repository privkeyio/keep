// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Key-path spends on each of a group's wallet chains over the in-process
//! `MemoryTransport`. A request names its chain only by id, and every co-signer
//! resolves the chaincode from its own stored wallet versions, so the aggregate
//! verifies under the output of the chain the co-signers know, and a co-signer
//! that does not know the chain refuses.

use std::sync::Arc;
use std::time::Duration;

use keep_core::frost::taproot::{verify_key_path_signature, TaprootTweak};
use keep_core::frost::{ThresholdConfig, TrustedDealer, WalletChaincode};
use keep_core::frost_bip32::legacy_chaincode;
use keep_core::wallet::WalletDescriptor;
use keep_frost_net::test_support::{bip86_wallet_version, MemoryBus};
use keep_frost_net::{
    CosignTransport, KeepDescriptorLookup, KfpNode, KfpNodeEvent, ServeHooks, TaprootTweakPayload,
};
use tokio::time::timeout;

const OTHER_CHAIN: [u8; 32] = [7u8; 32];

struct Group {
    group_pubkey: [u8; 32],
    /// The chaincode stored with the shares, `None` for a legacy group.
    own_chain: Option<[u8; 32]>,
    requester: Arc<KfpNode>,
}

/// A 2-of-3 legacy group whose node 3 requests and whose two co-signers
/// approve the test payload's spend. The requester stores wallet versions on
/// the chaincodes `requester_chains` returns for the legacy chaincode, and each
/// co-signer on those `co_signer_chains` returns.
async fn group(
    requester_chains: fn([u8; 32]) -> Vec<[u8; 32]>,
    co_signer_chains: fn([u8; 32]) -> Vec<[u8; 32]>,
) -> Group {
    group_with(WalletChaincode::Legacy, requester_chains, co_signer_chains).await
}

/// [`group`] with shares on `wallet_chaincode`.
async fn group_with(
    wallet_chaincode: WalletChaincode,
    requester_chains: fn([u8; 32]) -> Vec<[u8; 32]>,
    co_signer_chains: fn([u8; 32]) -> Vec<[u8; 32]>,
) -> Group {
    group_of_with(
        ThresholdConfig::two_of_three(),
        wallet_chaincode,
        move |i, legacy| {
            if i == 2 {
                requester_chains(legacy)
            } else {
                co_signer_chains(legacy)
            }
        },
    )
    .await
}

/// A group of `config` whose last node requests and whose other nodes
/// co-sign, node `i` storing wallet versions on the chaincodes `chains`
/// returns for `i` and the legacy chaincode.
async fn group_of(
    config: ThresholdConfig,
    chains: impl Fn(usize, [u8; 32]) -> Vec<[u8; 32]>,
) -> Group {
    group_of_with(config, WalletChaincode::Legacy, chains).await
}

/// [`group_of`] with shares on `wallet_chaincode`.
async fn group_of_with(
    config: ThresholdConfig,
    wallet_chaincode: WalletChaincode,
    chains: impl Fn(usize, [u8; 32]) -> Vec<[u8; 32]>,
) -> Group {
    let dealer = TrustedDealer::new(config).with_wallet_chaincode(wallet_chaincode);
    let (shares, _) = dealer.generate("mem-wallet-chain").unwrap();
    let group_pubkey = *shares[0].group_pubkey();
    let own_chain = shares[0].metadata.wallet_chaincode;
    let legacy = legacy_chaincode(&group_pubkey);
    let bus = MemoryBus::new();
    let requester = shares.len() - 1;
    let mut nodes: Vec<KfpNode> = shares
        .into_iter()
        .enumerate()
        .map(|(i, share)| {
            let chains = chains(i, legacy);
            let versions: Vec<WalletDescriptor> = chains
                .iter()
                .zip(1..)
                .map(|(chaincode, version)| bip86_wallet_version(&group_pubkey, chaincode, version))
                .collect();
            KfpNode::with_transport(
                share,
                bus.transport() as Arc<dyn CosignTransport>,
                None,
                None,
            )
            .expect("node")
            .with_descriptor_lookup(Arc::new(KeepDescriptorLookup::new(move || {
                Some(versions.clone())
            })))
        })
        .collect();
    for node in &nodes[..requester] {
        node.set_hooks(Arc::new(ServeHooks {
            refuse_raw_sign: false,
            require_structured_payload: false,
            auto_approve_oprf_eval: false,
            key_path_spend: keep_frost_net::KeySpendPolicy::new(
                vec![bitcoin::ScriptBuf::new_op_return([0u8; 4])],
                bitcoin::Amount::from_sat(100_000),
                bitcoin::Amount::from_sat(1_000),
            ),
            spend_window: keep_frost_net::KeySpendWindow::daily(10_000_000),
        }));
    }
    let mut rx = nodes[requester].subscribe();
    for node in &mut nodes {
        std::mem::forget(node.take_shutdown_handle());
    }
    let nodes: Vec<Arc<KfpNode>> = nodes.into_iter().map(Arc::new).collect();
    for node in &nodes {
        let node = Arc::clone(node);
        tokio::spawn(async move {
            let _ = node.run().await;
        });
    }
    timeout(Duration::from_secs(30), async {
        let mut discovered = std::collections::BTreeSet::new();
        while discovered.len() < requester {
            if let Ok(KfpNodeEvent::PeerDiscovered { share_index, .. }) = rx.recv().await {
                discovered.insert(share_index);
            }
        }
    })
    .await
    .expect("the requester must discover every co-signer");
    Group {
        group_pubkey,
        own_chain,
        requester: Arc::clone(&nodes[requester]),
    }
}

/// The BIP-86 output at `path` on `chaincode`.
fn output_on(g: &Group, chaincode: &[u8; 32], path: &[u32]) -> bitcoin::ScriptBuf {
    let internal =
        keep_core::frost::taproot::internal_key(&g.group_pubkey, chaincode, path).unwrap();
    TaprootTweak::default().script_pubkey(&internal).unwrap()
}

async fn spend(
    g: &Group,
    chaincode: &[u8; 32],
    path: &[u32],
    vout: u32,
) -> (
    bitcoin::ScriptBuf,
    [u8; 32],
    keep_frost_net::Result<[u8; 64]>,
) {
    let spent = output_on(g, chaincode, path);
    let (sighash, payload) = keep_frost_net::test_support::key_spend_payload_of(&spent, 0x00, vout);
    let result = timeout(
        Duration::from_secs(30),
        g.requester.request_key_path_spend(
            sighash.to_vec(),
            payload,
            chaincode,
            path.to_vec(),
            TaprootTweakPayload::default(),
        ),
    )
    .await
    .expect("the request must finish");
    (spent, sighash, result)
}

/// Every node stores a version on the legacy chain and one on another chain:
/// the group signs a spend on each, and each signature verifies only under
/// the output of its own chain.
#[tokio::test]
async fn the_group_signs_on_the_legacy_chain_and_a_stored_chain() {
    let chains = |legacy| vec![legacy, OTHER_CHAIN];
    let g = group(chains, chains).await;
    let legacy = legacy_chaincode(&g.group_pubkey);
    let path = [0u32, 3];

    let (on_legacy, sighash, sig) = spend(&g, &legacy, &path, 0).await;
    let sig = sig.expect("the group signs on the legacy chain");
    verify_key_path_signature(&sig, &sighash, &on_legacy).unwrap();

    let (on_other, sighash, sig) = spend(&g, &OTHER_CHAIN, &path, 1).await;
    let sig = sig.expect("the group signs on the stored chain");
    verify_key_path_signature(&sig, &sighash, &on_other).unwrap();
    assert_ne!(on_legacy, on_other);
    assert!(verify_key_path_signature(&sig, &sighash, &on_legacy).is_err());
}

/// A group whose stored versions are all on another chain signs there, and
/// its legacy chain is no longer one the requester signs on.
#[tokio::test]
async fn a_group_that_moved_chains_signs_only_on_its_stored_chain() {
    let chains = |_| vec![OTHER_CHAIN];
    let g = group(chains, chains).await;
    let path = [0u32, 5];
    let (spent, sighash, sig) = spend(&g, &OTHER_CHAIN, &path, 0).await;
    verify_key_path_signature(&sig.expect("signed on the stored chain"), &sighash, &spent).unwrap();

    let legacy = legacy_chaincode(&g.group_pubkey);
    let (_, _, refused) = spend(&g, &legacy, &path, 1).await;
    let e = refused.expect_err("the legacy chain is not this wallet's");
    assert!(e.to_string().contains("not on the legacy chain"), "{e}");
}

/// Co-signers with no stored version on the requested chain refuse it, and
/// the requester is told only that the chain is not available there. The
/// legacy chain, which they know, still signs.
#[tokio::test]
async fn a_co_signer_that_lacks_the_chain_refuses_it() {
    let g = group(|legacy| vec![legacy, OTHER_CHAIN], |_| Vec::new()).await;
    let path = [0u32, 7];
    let (_, _, refused) = spend(&g, &OTHER_CHAIN, &path, 0).await;
    let e = refused
        .expect_err("no co-signer knows the chain")
        .to_string();
    assert!(
        e.contains("wallet chain not available on this co-signer"),
        "{e}"
    );
    assert!(!e.contains("does not know"), "{e}");

    let legacy = legacy_chaincode(&g.group_pubkey);
    let (spent, sighash, sig) = spend(&g, &legacy, &path, 1).await;
    verify_key_path_signature(&sig.expect("signed on the legacy chain"), &sighash, &spent).unwrap();
}

/// The requester refuses a chain it does not know itself before asking
/// anyone.
#[tokio::test]
async fn a_requester_refuses_a_chain_it_does_not_know() {
    let g = group(|_| Vec::new(), |legacy| vec![legacy, OTHER_CHAIN]).await;
    let (_, _, refused) = spend(&g, &OTHER_CHAIN, &[0, 1], 0).await;
    let e = refused.expect_err("the requester does not know the chain");
    assert!(
        e.to_string().contains("does not know that wallet chain"),
        "{e}"
    );
}

/// Co-signers whose group moved to another chain refuse a legacy request from
/// a requester that still stores the legacy version, over the transport.
#[tokio::test]
async fn a_co_signer_refuses_the_legacy_chain_after_the_group_moved() {
    let g = group(|legacy| vec![legacy, OTHER_CHAIN], |_| vec![OTHER_CHAIN]).await;
    let legacy = legacy_chaincode(&g.group_pubkey);
    let path = [0u32, 9];
    let (_, _, refused) = spend(&g, &legacy, &path, 0).await;
    let e = refused
        .expect_err("the co-signers are no longer on the legacy chain")
        .to_string();
    assert!(
        e.contains("wallet chain not available on this co-signer"),
        "{e}"
    );

    let (spent, sighash, sig) = spend(&g, &OTHER_CHAIN, &path, 1).await;
    verify_key_path_signature(&sig.expect("signed on the stored chain"), &sighash, &spent).unwrap();
}

/// A group born with its own chaincode signs on it with no stored version,
/// and its co-signers refuse a legacy-chain request even from a requester
/// that stores a version on the legacy chain.
#[tokio::test]
async fn a_random_group_co_signer_refuses_the_legacy_chain() {
    let g = group_with(
        WalletChaincode::Random,
        |legacy| vec![legacy],
        |_| Vec::new(),
    )
    .await;
    let own = g.own_chain.expect("a random group");
    let path = [0u32, 4];
    let (spent, sighash, sig) = spend(&g, &own, &path, 0).await;
    verify_key_path_signature(
        &sig.expect("signed on the group's own chain"),
        &sighash,
        &spent,
    )
    .unwrap();

    let legacy = legacy_chaincode(&g.group_pubkey);
    let (_, _, refused) = spend(&g, &legacy, &path, 1).await;
    let e = refused
        .expect_err("a random group's co-signers never sign the legacy chain")
        .to_string();
    assert!(
        e.contains("wallet chain not available on this co-signer"),
        "{e}"
    );
}

/// A random group's requester with no stored version refuses the legacy
/// chain itself before asking anyone.
#[tokio::test]
async fn a_random_group_requester_refuses_the_legacy_chain() {
    let g = group_with(
        WalletChaincode::Random,
        |_| Vec::new(),
        |legacy| vec![legacy],
    )
    .await;
    let legacy = legacy_chaincode(&g.group_pubkey);
    let (_, _, refused) = spend(&g, &legacy, &[0, 6], 0).await;
    let e = refused.expect_err("the requester is not on the legacy chain");
    assert!(e.to_string().contains("not on the legacy chain"), "{e}");
}

/// In a 2-of-5 group where one co-signer of four knows the requested chain,
/// the requester keeps selecting until it reaches that co-signer, however
/// many of the others it picks first. Selection is random, so the spend is
/// repeated until one reaches it only after all three others refused.
#[tokio::test]
async fn a_request_reaches_the_one_co_signer_that_knows_the_chain() {
    let g = group_of(ThresholdConfig::new(2, 5).unwrap(), |i, legacy| match i {
        0 | 4 => vec![legacy, OTHER_CHAIN],
        _ => vec![legacy],
    })
    .await;
    let mut rx = g.requester.subscribe();
    for n in 0..40u32 {
        let path = [0u32, n];
        let (spent, sighash, sig) = spend(&g, &OTHER_CHAIN, &path, n).await;
        verify_key_path_signature(
            &sig.unwrap_or_else(|e| panic!("spend {n} must reach the co-signer on the chain: {e}")),
            &sighash,
            &spent,
        )
        .unwrap();
        let mut refusals = std::collections::BTreeSet::new();
        while let Ok(event) = rx.try_recv() {
            if let KfpNodeEvent::SigningFailed {
                error,
                offending_index: Some(idx),
                ..
            } = event
            {
                if error.contains("wallet chain not available on this co-signer") {
                    refusals.insert(idx);
                }
            }
        }
        assert!(!refusals.contains(&1), "{refusals:?}");
        if refusals.len() == 3 {
            return;
        }
    }
    panic!("no spend selected the three co-signers without the chain first");
}
