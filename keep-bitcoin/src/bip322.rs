// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! BIP-322 simple signatures for taproot key-path addresses: the `to_sign`
//! virtual transaction is signed like any key-path spend, and the signature is
//! its witness stack.

use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::psbt::Psbt;
use bitcoin::script::PushBytesBuf;
use bitcoin::{
    absolute::LockTime, consensus, opcodes, transaction::Version, Amount, OutPoint, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Witness,
};

use crate::error::{BitcoinError, Result};

const TAG: &[u8] = b"BIP0322-signed-message";

/// Whether `tx` has the shape of a BIP-322 `to_sign`, in any variant: its only
/// output is a zero-value OP_RETURN, so it moves no money. Its message can
/// authorize where payouts go, and a signer shown only the transaction is not
/// shown the message, so only a command that builds it from the message signs
/// one.
pub fn is_message_proof(tx: &Transaction) -> bool {
    matches!(tx.output.as_slice(), [only] if only.value == Amount::ZERO && only.script_pubkey.is_op_return())
}

/// The refusal for a PSBT that [`is_message_proof`] matches.
pub const MESSAGE_PROOF_REFUSAL: &str =
    "its only output is a zero-value OP_RETURN, as a BIP-322 message proof's is; \
     a message is signed with wallet sign-message, which shows it";

/// The BIP-340 tagged hash of `message` that `to_spend` commits to.
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(TAG);
    let mut engine = sha256::HashEngine::default();
    engine.input(tag.as_ref());
    engine.input(tag.as_ref());
    engine.input(message);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// The `to_spend` transaction whose only output, worth nothing, is
/// `message_challenge`.
pub fn to_spend(message_challenge: &ScriptBuf, message: &[u8]) -> Transaction {
    let script_sig = bitcoin::script::Builder::new()
        .push_opcode(opcodes::OP_0)
        .push_slice(PushBytesBuf::from(message_hash(message)))
        .into_script();
    Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig,
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: message_challenge.clone(),
        }],
    }
}

/// The unsigned `to_sign` transaction for a simple signature, as a PSBT whose
/// only input carries the `to_spend` output it spends.
pub fn to_sign(message_challenge: &ScriptBuf, message: &[u8]) -> Result<Psbt> {
    let spent = to_spend(message_challenge, message);
    let tx = Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(spent.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![opcodes::all::OP_RETURN.to_u8()]),
        }],
    };
    let mut psbt =
        Psbt::from_unsigned_tx(tx).map_err(|e| BitcoinError::InvalidPsbt(e.to_string()))?;
    psbt.inputs[0].witness_utxo = Some(spent.output[0].clone());
    Ok(psbt)
}

/// The simple signature of a `to_sign` PSBT whose input has its key-path
/// signature: the witness stack, consensus-encoded and base64-encoded, with no
/// variant prefix, which is what Bitcoin Knots and Core `verifymessage` read.
pub fn simple_signature(psbt: &Psbt) -> Result<String> {
    let signature = psbt
        .inputs
        .first()
        .and_then(|input| input.tap_key_sig)
        .ok_or_else(|| BitcoinError::Signing("the message is not signed".into()))?;
    let witness = Witness::p2tr_key_spend(&signature);
    Ok(STANDARD.encode(consensus::serialize(&witness)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::{Address, Network};
    use std::str::FromStr;

    fn script(address: &str) -> ScriptBuf {
        Address::from_str(address)
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap()
            .script_pubkey()
    }

    #[test]
    fn the_virtual_transactions_match_the_bip_vectors() {
        let challenge = script("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
        for (message, hash, spend_txid, sign_txid) in [
            (
                "",
                "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1",
                "c5680aa69bb8d860bf82d4e9cd3504b55dde018de765a91bb566283c545a99a7",
                "1e9654e951a5ba44c8604c4de6c67fd78a27e81dcadcfe1edf638ba3aaebaed6",
            ),
            (
                "Hello World",
                "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a",
                "b79d196740ad5217771c1098fc4a4b51e0535c32236c71f1ea4d61a2d603352b",
                "88737ae86f2077145f93cc4b153ae9a1cb8d56afa511988c149c5c8c9d93bddf",
            ),
        ] {
            assert_eq!(hex::encode(message_hash(message.as_bytes())), hash);
            assert_eq!(
                to_spend(&challenge, message.as_bytes())
                    .compute_txid()
                    .to_string(),
                spend_txid
            );
            assert_eq!(
                to_sign(&challenge, message.as_bytes())
                    .unwrap()
                    .unsigned_tx
                    .compute_txid()
                    .to_string(),
                sign_txid
            );
        }
    }

    #[test]
    fn the_bip_taproot_signature_verifies_over_to_sign() {
        let challenge = script("bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler");
        let psbt = to_sign(&challenge, b"No prefix fallback").unwrap();
        let witness: Witness = consensus::deserialize(
            &STANDARD
                .decode("AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R")
                .unwrap(),
        )
        .unwrap();
        let signature = bitcoin::taproot::Signature::from_slice(&witness[0]).unwrap();
        assert_eq!(signature.sighash_type, TapSighashType::Default);
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[psbt.inputs[0].witness_utxo.clone().unwrap()]),
                TapSighashType::Default,
            )
            .unwrap();
        let key = XOnlyPublicKey::from_slice(&challenge.as_bytes()[2..]).unwrap();
        Secp256k1::verification_only()
            .verify_schnorr(
                &schnorr::Signature::from_slice(&witness[0]).unwrap(),
                &Message::from_digest(sighash.to_byte_array()),
                &key,
            )
            .unwrap();

        let mut signed = psbt;
        signed.inputs[0].tap_key_sig = Some(signature);
        assert_eq!(
            simple_signature(&signed).unwrap(),
            "AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R"
        );
    }

    #[test]
    fn every_bip322_variant_is_a_message_proof_and_a_spend_is_not() {
        let challenge = script("bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler");
        let simple = to_sign(&challenge, b"m").unwrap().unsigned_tx;
        assert!(is_message_proof(&simple));
        let mut full = simple.clone();
        full.version = Version::TWO;
        full.input[0].sequence = Sequence(144);
        assert!(is_message_proof(&full));
        let mut funds = full.clone();
        funds.input.push(TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 1),
            ..simple.input[0].clone()
        });
        assert!(is_message_proof(&funds));

        let mut tagged = simple.clone();
        tagged.output.insert(
            0,
            TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: challenge.clone(),
            },
        );
        assert!(!is_message_proof(&tagged));
        let mut paying = simple;
        paying.output[0].script_pubkey = challenge;
        assert!(!is_message_proof(&paying));
    }

    #[test]
    fn an_unsigned_message_has_no_signature() {
        let challenge = script("bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler");
        assert!(simple_signature(&to_sign(&challenge, b"m").unwrap()).is_err());
    }
}
