// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use frost_secp256k1_tr::round1::SigningCommitments;
use frost_secp256k1_tr::{Identifier, SigningPackage};

use nostr_sdk::prelude::*;
use tracing::debug;

use keep_core::error::{CryptoError, FrostError, KeepError, NetworkError, Result, StorageError};

use crate::output::Output;
use crate::signer::hardware::{PinnedShare, SpendKey, DEVICE_SESSION_TIMEOUT};
use crate::signer::{HardwareSigner, NonceStore};

/// Time kept back from the device session for the `frost_sign` round trip.
const ROUND2_MARGIN: Duration = Duration::from_secs(5);

fn encode_commitment(commitments: &SigningCommitments) -> Result<String> {
    commitments
        .serialize()
        .map(hex::encode)
        .map_err(|e| KeepError::FrostErr(FrostError::commitment(e.to_string())))
}

/// The kind-21104 request asking the group to sign `message`.
fn request_event(keys: &Keys, group_npub: &str, message: &str, session_hex: &str) -> Result<Event> {
    let content = serde_json::json!({
        "message_type": "raw",
        "payload": message,
        "request_id": session_hex,
    })
    .to_string();
    EventBuilder::new(Kind::Custom(21104), &content)
        .tag(Tag::custom(
            TagKind::custom("d"),
            vec![group_npub.to_string()],
        ))
        .tag(Tag::custom(
            TagKind::custom("request_id"),
            vec![session_hex.to_string()],
        ))
        .tag(Tag::custom(
            TagKind::custom("message_type"),
            vec!["raw".to_string()],
        ))
        .sign_with_keys(keys)
        .map_err(|e| {
            KeepError::CryptoErr(CryptoError::invalid_signature(format!("sign event: {e}")))
        })
}

async fn publish(out: &Output, client: &Client, event: &Event, what: &str) -> Result<()> {
    let spinner = out.spinner(what);
    client
        .send_event(event)
        .await
        .map_err(|e| KeepError::NetworkErr(NetworkError::publish(e.to_string())))?;
    spinner.finish();
    Ok(())
}

/// A kind-21105 reply to the sign request `request`, from participant
/// `our_index`.
fn reply_event(
    keys: &Keys,
    request: &Event,
    relay: &str,
    session_hex: &str,
    our_index: u16,
    status: &str,
    content: serde_json::Value,
) -> Result<Event> {
    EventBuilder::new(Kind::Custom(21105), content.to_string())
        .tag(Tag::custom(
            TagKind::custom("e"),
            vec![request.id.to_hex(), relay.to_string(), "reply".to_string()],
        ))
        .tag(Tag::custom(
            TagKind::custom("request_id"),
            vec![session_hex.to_string()],
        ))
        .tag(Tag::custom(
            TagKind::custom("participant_index"),
            vec![our_index.to_string()],
        ))
        .tag(Tag::custom(
            TagKind::custom("status"),
            vec![status.to_string()],
        ))
        .sign_with_keys(keys)
        .map_err(|e| KeepError::CryptoErr(CryptoError::invalid_signature(format!("{status}: {e}"))))
}

/// A peer's round-1 commitment from a kind-21105 `content`, or `None` if it is
/// for another session, names no participant in `1..=participants`, or holds
/// no valid commitment.
fn peer_commitment(
    content: &str,
    session_hex: &str,
    participants: u16,
) -> Option<(u16, SigningCommitments)> {
    let content: serde_json::Value = serde_json::from_str(content).ok()?;
    if content.get("request_id")?.as_str()? != session_hex {
        return None;
    }
    let index = u16::try_from(content.get("participant_index")?.as_u64()?).ok()?;
    if index == 0 || index > participants {
        return None;
    }
    let bytes = hex::decode(content.get("commitment")?.as_str()?).ok()?;
    let commitments = SigningCommitments::deserialize(&bytes).ok()?;
    Some((index, commitments))
}

/// Add `received` to `collected` until it holds `threshold` commitments, never
/// replacing one already held. Returns the indexes added.
fn add_commitments(
    collected: &mut BTreeMap<u16, SigningCommitments>,
    received: impl IntoIterator<Item = (u16, SigningCommitments)>,
    threshold: u16,
) -> Vec<u16> {
    let mut added = Vec::new();
    for (index, commitments) in received {
        if collected.len() >= threshold as usize {
            break;
        }
        if let Entry::Vacant(e) = collected.entry(index) {
            e.insert(commitments);
            added.push(index);
        }
    }
    added
}

/// Poll the relay for peer commitments to `request` until `collected` holds
/// `threshold`, giving up at `deadline`, after which the device has dropped
/// the session its commitment belongs to.
#[allow(clippy::too_many_arguments)]
async fn collect_commitments(
    out: &Output,
    client: &Client,
    keys: &Keys,
    request: &Event,
    session_hex: &str,
    mut collected: BTreeMap<u16, SigningCommitments>,
    threshold: u16,
    participants: u16,
    deadline: Instant,
) -> Result<BTreeMap<u16, SigningCommitments>> {
    let filter = Filter::new()
        .kind(Kind::Custom(21105))
        .custom_tag(SingleLetterTag::lowercase(Alphabet::E), request.id.to_hex());
    while collected.len() < threshold as usize {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(KeepError::NetworkErr(NetworkError::timeout(format!(
                "waiting for peer commitments: the device drops a signing session {}s \
                 after its commitment, so this session has expired; start the signing again",
                DEVICE_SESSION_TIMEOUT.as_secs()
            ))));
        }

        let events = client
            .fetch_events(filter.clone(), remaining.min(Duration::from_secs(5)))
            .await
            .map_err(|e| KeepError::NetworkErr(NetworkError::request(e.to_string())))?;

        let received = events
            .iter()
            .filter(|ev| ev.pubkey != keys.public_key())
            .filter_map(|ev| peer_commitment(&ev.content, session_hex, participants));
        for index in add_commitments(&mut collected, received, threshold) {
            out.success(&format!("Received commitment from participant {index}"));
        }

        if collected.len() < threshold as usize {
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_secs(2))).await;
        }
    }
    Ok(collected)
}

fn signing_package(
    commitments: BTreeMap<u16, SigningCommitments>,
    message: &[u8; 32],
) -> Result<SigningPackage> {
    let mut by_identifier = BTreeMap::new();
    for (index, c) in commitments {
        let id = Identifier::try_from(index)
            .map_err(|e| KeepError::FrostErr(FrostError::invalid_share(e.to_string())))?;
        by_identifier.insert(id, c);
    }
    Ok(SigningPackage::new(by_identifier, message))
}

/// Round 2: the device's signature share for `package`, as the hex keep
/// publishes or prints. Only a share that verifies against keep's pinned
/// verifying share under `spend` is returned, and in keep's own
/// serialization of it.
pub(crate) fn round2(
    signer: &mut HardwareSigner,
    group: &str,
    session_id: &[u8; 32],
    pinned: &PinnedShare,
    spend: &SpendKey,
    package: &SigningPackage,
) -> Result<String> {
    let share = signer
        .frost_sign(group, session_id, package)
        .map_err(|e| KeepError::FrostErr(FrostError::session(format!("sign failed: {e}"))))?;
    pinned
        .verify(spend, package, &share)
        .map_err(|e| KeepError::FrostErr(FrostError::invalid_share(e.to_string())))?;
    Ok(hex::encode(share.serialize()))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_frost_network_sign_hardware(
    out: &Output,
    path: &Path,
    group_npub: &str,
    message: &str,
    relay: &str,
    device: &str,
    pinned: &PinnedShare,
    threshold: u16,
    participants: u16,
) -> Result<()> {
    let message_arr: [u8; 32] = hex::decode(message)
        .map_err(|_| KeepError::InvalidInput("Invalid message hex".into()))?
        .try_into()
        .map_err(|_| KeepError::InvalidInput("Message must be 32 bytes (64 hex chars)".into()))?;

    // Route through the core helper rather than a thread RNG: it applies the
    // entropy health check and fails closed, which a direct `rand::rng()` skips.
    let session_id: [u8; 32] = keep_core::entropy::try_random_bytes()?;
    let session_hex = hex::encode(session_id);

    out.newline();
    out.header("FROST Hardware Sign via Relay");
    out.field("Device", device);
    out.field("Group", group_npub);
    out.field("Message", message);
    out.field("Relay", relay);
    out.newline();

    let mut nonce_store = NonceStore::open(path)
        .map_err(|e| KeepError::StorageErr(StorageError::database(format!("nonce store: {e}"))))?;
    let (available, used) = nonce_store.nonce_stats(group_npub);
    out.info(&format!("Nonce status: {available} available, {used} used"));

    let (mut signer, _) = crate::commands::frost_hardware::connect_device(out, device)?;

    let our_index = pinned.index();
    debug_assert!(our_index != 0, "a pinned share index is never 0");
    if our_index > participants {
        return Err(KeepError::FrostErr(FrostError::invalid_share(format!(
            "share index {our_index} is outside 1..={participants}"
        ))));
    }

    let spend = pinned
        .spend_key(Vec::new(), None)
        .map_err(|e| KeepError::FrostErr(FrostError::invalid_share(e.to_string())))?;
    let spinner = out.spinner("Creating commitment (round 1)...");
    let commitment = signer
        .frost_commit(group_npub, &session_id, &message_arr, &spend)
        .map_err(|e| KeepError::FrostErr(FrostError::commitment(e.to_string())))?;
    let deadline = Instant::now() + DEVICE_SESSION_TIMEOUT - ROUND2_MARGIN;
    spinner.finish();

    let commitment_hex = encode_commitment(&commitment)?;

    if !nonce_store
        .check_and_add_nonce(group_npub, &commitment_hex, Some(&session_hex))
        .map_err(|e| {
            KeepError::StorageErr(StorageError::database(format!("nonce tracking: {e}")))
        })?
    {
        return Err(KeepError::FrostErr(FrostError::session(
            "nonce has already been used - aborting to prevent key compromise",
        )));
    }

    out.field("Share index", &our_index.to_string());
    out.field("Commitment", &commitment_hex);
    out.field("Session ID", &session_hex);
    out.newline();

    let rt =
        tokio::runtime::Runtime::new().map_err(|e| KeepError::Runtime(format!("tokio: {e}")))?;

    rt.block_on(async {
        let keys = Keys::generate();
        let client =
            crate::pinning::connect_client(path, &[relay.to_string()], keys.clone()).await?;

        out.info("Connected to relay");
        out.field(
            "Node pubkey",
            &keys.public_key().to_bech32().unwrap_or_default(),
        );
        out.newline();

        let request_event = request_event(&keys, group_npub, message, &session_hex)?;
        publish(
            out,
            &client,
            &request_event,
            "Publishing sign request (Kind 21104)...",
        )
        .await?;
        out.field("Request Event ID", &request_event.id.to_hex());

        let response_event = reply_event(
            &keys,
            &request_event,
            relay,
            &session_hex,
            our_index,
            "commitment",
            serde_json::json!({
                "request_id": session_hex,
                "participant_index": our_index,
                "commitment": commitment_hex,
            }),
        )?;

        publish(
            out,
            &client,
            &response_event,
            "Publishing our commitment (Kind 21105)...",
        )
        .await?;

        out.info("Waiting for peer commitments...");
        out.field("Threshold", &format!("{threshold}-of-{participants}"));
        let commitments = collect_commitments(
            out,
            &client,
            &keys,
            &request_event,
            &session_hex,
            BTreeMap::from([(our_index, commitment)]),
            threshold,
            participants,
            deadline,
        )
        .await?;

        out.newline();
        out.success(&format!(
            "Collected {} commitments, proceeding to round 2",
            commitments.len()
        ));

        let package = signing_package(commitments, &message_arr)?;
        let spinner = out.spinner("Generating signature share (round 2)...");
        let sig_share_hex = round2(
            &mut signer,
            group_npub,
            &session_id,
            pinned,
            &spend,
            &package,
        );
        spinner.finish();
        let sig_share_hex = sig_share_hex?;
        // The share is published in the signature event below (its intended
        // egress); keep the raw material off the default console and behind
        // RUST_LOG=debug rather than printing it unconditionally (#788).
        debug!(share = %sig_share_hex, "generated our signature share");

        let sig_event = reply_event(
            &keys,
            &request_event,
            relay,
            &session_hex,
            our_index,
            "signature_share",
            serde_json::json!({
                "request_id": session_hex,
                "participant_index": our_index,
                "signature_share": sig_share_hex,
            }),
        )?;

        publish(out, &client, &sig_event, "Publishing signature share...").await?;

        out.newline();
        out.success("Signature share published!");
        out.info("Waiting for coordinator to aggregate final signature...");

        Ok::<_, KeepError>(())
    })?;

    Ok(())
}

/// Hardware nonce pre-commitment is refused: protocol 2 firmware keeps its
/// nonces in RAM for one short session bound to the message given at
/// `frost_commit`, so commitments made ahead of time can never be used.
pub fn cmd_frost_network_nonce_precommit(
    group: &str,
    relay: &str,
    device: &str,
    count: u32,
) -> Result<()> {
    debug!(group, relay, device, count, "nonce precommit refused");
    Err(KeepError::InvalidInput(
        "hardware nonce pre-commitment is not available: keep-esp32 device protocol 2 \
         keeps each nonce in RAM for one signing session bound to its message, so \
         commitments made ahead of time could never be used. Sign with \
         `keep frost network sign --hardware`, which commits per request."
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::hardware::testing::{group, imported, invalid_commitment, software_peer};

    fn package_with_device(
        signer: &mut HardwareSigner,
        shares: &[keep_core::frost::SharePackage],
        session: &[u8; 32],
        message: &[u8; 32],
    ) -> SigningPackage {
        let device = signer
            .frost_commit("g", session, message, &SpendKey::default())
            .unwrap();
        let peer = software_peer(shares, &SpendKey::default());
        signing_package(
            BTreeMap::from([(1, device), (2, peer.commitments)]),
            message,
        )
        .unwrap()
    }

    #[test]
    fn round2_returns_only_a_verified_share() {
        let shares = group(false);
        let (mut signer, _, pinned) = imported(&shares);
        let package = package_with_device(&mut signer, &shares, &[1; 32], &[7; 32]);
        let hex = round2(
            &mut signer,
            "g",
            &[1; 32],
            &pinned,
            &SpendKey::default(),
            &package,
        )
        .unwrap();
        let share =
            frost_secp256k1_tr::round2::SignatureShare::deserialize(&hex::decode(&hex).unwrap())
                .unwrap();
        pinned
            .verify(&SpendKey::default(), &package, &share)
            .unwrap();
    }

    #[test]
    fn round2_publishes_nothing_for_a_tampered_share() {
        let shares = group(true);
        let (mut signer, device, pinned) = imported(&shares);
        device.lock().unwrap().tamper_share = true;
        let package = package_with_device(&mut signer, &shares, &[2; 32], &[7; 32]);
        let e = round2(
            &mut signer,
            "g",
            &[2; 32],
            &pinned,
            &SpendKey::default(),
            &package,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("does not verify"), "{e}");
    }

    fn content(session: &str, index: serde_json::Value, commitment: &str) -> String {
        serde_json::json!({
            "request_id": session,
            "participant_index": index,
            "commitment": commitment,
        })
        .to_string()
    }

    #[test]
    fn peer_commitments_are_checked() {
        let shares = group(false);
        let good = software_peer(&shares, &SpendKey::default()).commitments;
        let hex = encode_commitment(&good).unwrap();
        let session = "aa";

        assert_eq!(
            peer_commitment(&content(session, 2.into(), &hex), session, 3).map(|(i, _)| i),
            Some(2)
        );
        for index in [
            serde_json::json!(0),
            serde_json::json!(4),
            serde_json::json!(65538),
            serde_json::json!(u64::MAX),
            serde_json::json!(-1),
            serde_json::json!("2"),
            serde_json::Value::Null,
        ] {
            assert!(
                peer_commitment(&content(session, index.clone(), &hex), session, 3).is_none(),
                "{index}"
            );
        }
        assert!(peer_commitment(&content("bb", 2.into(), &hex), session, 3).is_none());
        assert!(peer_commitment(&content(session, 2.into(), "zz"), session, 3).is_none());
        let bad = invalid_commitment(&good);
        assert!(
            peer_commitment(&content(session, 2.into(), &hex::encode(bad)), session, 3).is_none(),
            "an invalid commitment point is skipped"
        );
        assert!(peer_commitment("not json", session, 3).is_none());
    }

    #[test]
    fn commitments_stop_at_threshold() {
        let shares = group(false);
        let c = software_peer(&shares, &SpendKey::default()).commitments;
        let mut collected = BTreeMap::from([(1, c)]);
        let added = add_commitments(&mut collected, [(1, c), (3, c), (2, c), (4, c)], 2);
        assert_eq!(added, [3]);
        assert_eq!(collected.keys().copied().collect::<Vec<_>>(), [1, 3]);
    }

    #[test]
    fn nonce_precommit_is_refused() {
        let e = cmd_frost_network_nonce_precommit("g", "wss://r", "/dev/null", 10)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not available"), "{e}");
    }
}
