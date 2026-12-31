// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Shared DKG coordination primitives, extracted from `keep-cli` so the CLI and
//! keep-mobile drive one audited implementation instead of two (see
//! `docs/DKG_CEREMONY.md`). This module currently holds the roster/authentication
//! layer — the signed kind-31101 group announcement, the `index → pubkey` roster
//! it pins, the author-binding intake gate, the canonical `frost_group_id`, and
//! the equivocation-confirmation decision. The round-1/2/confirm coordination
//! loops move here in later phases.
//!
//! Errors flow as `keep_core::error::Result` (the type the extracted code already
//! used); `FrostNetError` wraps `KeepError` via `#[from]`, so keep-frost-net
//! callers can `?` these directly.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use nostr_sdk::prelude::*;
use zeroize::Zeroizing;

use keep_core::error::{CryptoError, DkgFailure, FrostError, KeepError, NetworkError, Result};
use keep_core::frost::dkg::{
    SoftwareDkgResult, SoftwareDkgSession, SoftwareRound1Wire, SoftwareRound2Wire,
};

/// Upper bound on distinct relay events tracked per software-DKG polling loop.
/// A DKG topic only ever carries a handful of packages; a set this large means
/// the relay is flooding junk, so we abort rather than grow memory unbounded
/// for the timeout window.
pub const MAX_DKG_EVENTS_SEEN: usize = 8192;

/// Signed group announcement (identity/roster). Public relay data.
/// Group announcement kind. **Addressable** (NIP-01 30000-39999), not
/// ephemeral: relays persist the newest event per `(author, kind, d)`, which is
/// exactly the semantics a roster wants and what makes `fetch_group_roster`
/// possible at all. The round kinds below are deliberately ephemeral because
/// they are live coordination traffic, but an announcement that no one can
/// retrieve later is useless, and 21101 was in the ephemeral range so relays
/// dropped it the moment it was forwarded.
pub const DKG_KIND_ANNOUNCE: u16 = 31101;
/// Round-1 package broadcast (public FROST commitment + PoK).
pub const DKG_KIND_ROUND1: u16 = 21102;
/// Round-2 share, NIP-44-encrypted per recipient to the recipient's roster key.
pub const DKG_KIND_ROUND2: u16 = 21103;
/// Group-key / transcript confirmation (equivocation check).
pub const DKG_KIND_CONFIRM: u16 = 21107;

/// (index -> pubkey) roster fetched from a signed kind-31101 group
/// announcement, used to authenticate DKG participants (#674).
///
/// Every DKG event is signed with the participant's per-group subkey (the one
/// whose pubkey appears in the announcement). Round 1 and round 2 intake reject
/// any event whose author does not match the expected pubkey for its
/// `sender_index`, closing the pre-#674 window where an unauthenticated relay
/// writer could hijack a victim's index (DoS) or, with enough participation,
/// silently join a group as a rogue co-generator.
#[derive(Clone, Debug)]
pub struct DkgRoster {
    pub threshold: u8,
    pub participants: u8,
    /// 1-indexed participant number -> announced pubkey.
    pub by_index: BTreeMap<u16, PublicKey>,
    /// The canonical `frost_group_id` this roster hash-binds to (§5). Kept so the
    /// DKG transcript can fold in the authenticated group id without re-deriving
    /// it from a possibly-private `d`-tag channel.
    pub group_id: [u8; 32],
}

impl DkgRoster {
    /// Expected pubkey for the given 1-indexed participant.
    pub fn expected_pubkey(&self, index: u16) -> Result<&PublicKey> {
        self.by_index.get(&index).ok_or_else(|| {
            KeepError::FrostErr(FrostError::invalid_config(format!(
                "roster has no entry for participant index {index}"
            )))
        })
    }

    /// #674: the single audited authentication gate for DKG intake. Returns
    /// `true` only when `author` is exactly the pubkey the roster pins to
    /// `sender_index`; otherwise it warns (with `what` naming the round) and
    /// returns `false` so the caller drops the event. Both rounds on both the
    /// hardware and software paths funnel through here, so a relay writer that
    /// cannot produce the pinned key's signature can never speak for an index.
    pub fn authenticates(&self, sender_index: u16, author: &PublicKey, what: &str) -> bool {
        match self.expected_pubkey(sender_index) {
            Ok(expected) if expected == author => true,
            Ok(expected) => {
                tracing::warn!(
                    sender_index,
                    %author,
                    %expected,
                    "Rejecting {what}: author does not match the roster-pinned key"
                );
                false
            }
            Err(e) => {
                tracing::warn!(
                    sender_index,
                    error = %e,
                    "Ignoring {what} with unroster'd sender_index"
                );
                false
            }
        }
    }
}

/// Parse a hex-or-bech32 npub / hex pubkey string into a `nostr_sdk::PublicKey`.
pub fn parse_pubkey(s: &str) -> Result<PublicKey> {
    PublicKey::parse(s).map_err(|e| {
        KeepError::InvalidInput(format!("could not parse participant pubkey {s:?}: {e}"))
    })
}

/// Decide one peer's transcript confirmation against our own during the DKG
/// equivocation check. `Ok(true)` when it matches and is a newly-counted peer,
/// `Ok(false)` when that peer was already counted, and
/// [`DkgFailure::TranscriptMismatch`] when the peer reports a DIFFERENT
/// transcript, on which the DKG must abort rather than persist a split keyset.
/// Extracted so the equivocation decision is unit-testable without relay I/O.
///
/// The confirmed value is the §5 [`dkg_transcript`] hash, not just the group
/// key: two victims can derive the *same* group key from *different* round-1
/// sets, and only the transcript (which folds in each round-1 commitment)
/// detects that equivocation.
pub fn accept_group_key_confirmation(
    ours: &str,
    sender_index: u16,
    theirs: &str,
    already_confirmed: &mut HashSet<u16>,
) -> Result<bool> {
    if theirs.trim() != ours {
        return Err(dkg_failed(DkgFailure::TranscriptMismatch {
            participant: sender_index,
        }));
    }
    Ok(already_confirmed.insert(sender_index))
}

/// Compute the §5 DKG transcript: the confirmed value each participant signs and
/// compares during the equivocation check. Strictly stronger than comparing the
/// group key alone — folding in the per-round-1 commitments is what defeats
/// same-key equivocation, and binding `group_id` folds in the whole
/// authenticated roster.
///
/// ```text
/// transcript = SHA256(
///   "keep-frost-dkg-transcript-v2"
///   ‖ group_id                                   (32)
///   ‖ threshold_be (2) ‖ participants_be (2)
///   ‖ for j in 1..=n:  index_be(2) ‖ pk_j (32)          // roster, ordered
///   ‖ for j in 1..=n:  SHA256(round1_pkg_bytes_j)       // commitment per round-1 pkg
///   ‖ 0x01 ‖ for j in 1..=n:  chaincode_commitment_j (32)
///     or 0x00 for a group on the legacy wallet chaincode
///   ‖ group_pubkey                               (32)
/// )
/// ```
///
/// `round1_pkgs_by_index` carries the raw FROST round-1 package bytes (the
/// `package.serialize()` output, before any hex/JSON framing) for every
/// participant, ours included. Fails closed if any index in `1..=participants`
/// is absent from the roster, the round-1 map or the chaincode commitments, so a
/// transcript can never be computed over a partial set.
///
/// `chaincode_commitments` are the round-1 commitments the revealed chaincode
/// parts were checked against. Agreeing on them is agreeing on the wallet
/// chaincode, without publishing anything derived from it.
pub fn dkg_transcript(
    group_id: &[u8; 32],
    threshold: u8,
    participants: u8,
    roster_by_index: &BTreeMap<u16, PublicKey>,
    round1_pkgs_by_index: &BTreeMap<u16, Vec<u8>>,
    chaincode_commitments: Option<&BTreeMap<u16, [u8; 32]>>,
    group_pubkey: &[u8; 32],
) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"keep-frost-dkg-transcript-v2");
    hasher.update(group_id);
    hasher.update((threshold as u16).to_be_bytes());
    hasher.update((participants as u16).to_be_bytes());
    for idx in 1..=participants as u16 {
        let pk = roster_by_index.get(&idx).ok_or_else(|| {
            KeepError::FrostErr(FrostError::dkg(format!(
                "transcript: roster is missing participant index {idx}"
            )))
        })?;
        hasher.update(idx.to_be_bytes());
        hasher.update(pk.as_bytes());
    }
    for idx in 1..=participants as u16 {
        let pkg = round1_pkgs_by_index.get(&idx).ok_or_else(|| {
            KeepError::FrostErr(FrostError::dkg(format!(
                "transcript: missing round-1 package for participant index {idx}"
            )))
        })?;
        hasher.update(Sha256::digest(pkg));
    }
    hasher.update([chaincode_commitments.is_some() as u8]);
    if let Some(commitments) = chaincode_commitments {
        for idx in 1..=participants as u16 {
            hasher.update(commitments.get(&idx).ok_or_else(|| {
                KeepError::FrostErr(FrostError::dkg(format!(
                    "transcript: missing chaincode commitment for participant index {idx}"
                )))
            })?);
        }
    }
    hasher.update(group_pubkey);
    Ok(hasher.finalize().into())
}

/// Canonical group_id preimage, the single source of truth for the group
/// identifier:
///
/// ```text
/// sha256("frost-group-id-v3"
///        || len(name) || name
///        || [threshold] || [participants]
///        || len(pubkeys)
///        || for each pubkey in 1..=participants order: len(bech32) || bech32)
/// ```
///
/// Every variable-length field is length-prefixed so the preimage is
/// unambiguous, and each pubkey is canonicalized to bech32 so the same roster
/// written in hex and in bech32 yields one id.
///
/// Both `cmd_frost_network_group_create` (which mints the id) and roster
/// verification (which re-derives it to hash-bind an announcement to its
/// queried `d` tag) MUST call this so the two can never drift: a relay writer
/// who republishes a rogue kind-31101 with the same `d` tag but different
/// p-tags cannot fake a preimage under sha256.
pub fn frost_group_id(
    name: &str,
    threshold: u8,
    participants: u8,
    ordered_npubs: &[String],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    // Every variable-length field is length-prefixed so the preimage is
    // unambiguous. Plain concatenation let a name absorb the start of the first
    // pubkey: ("ab", ["c"]) and ("a", ["bc"]) produced identical group ids, so
    // two different groups could share an id and therefore a roster binding.
    let mut hasher = Sha256::new();
    hasher.update(b"frost-group-id-v3");
    hasher.update((name.len() as u32).to_be_bytes());
    hasher.update(name.as_bytes());
    hasher.update([threshold]);
    hasher.update([participants]);
    hasher.update((ordered_npubs.len() as u32).to_be_bytes());
    for npub in ordered_npubs {
        // Canonicalize here rather than at the call sites. The same key written
        // as hex and as bech32 must yield the same group id, or a CLI roster and
        // a mobile roster for one group derive different ids, land on different
        // `d`-tag channels, and never see each other. Normalizing inside the
        // hash makes every caller correct by construction. Entries that are not
        // pubkeys at all are hashed verbatim; that only happens in tests, and
        // the length prefix keeps the preimage unambiguous either way.
        let canonical = PublicKey::parse(npub)
            .ok()
            .and_then(|pk| pk.to_bech32().ok())
            .unwrap_or_else(|| npub.clone());
        hasher.update((canonical.len() as u32).to_be_bytes());
        hasher.update(canonical.as_bytes());
    }
    hasher.finalize().into()
}

/// Build the roster for a group from its name, `(threshold, participants)` and
/// each participant's per-group subkey in index order, the same fields
/// `frost_group_id` hashes. Every roster passes through here: one the
/// coordinator handed over out of band because it was never published (§3 C2),
/// one parsed from a kind-31101 announcement, and one `group-create` assembles.
///
/// The list is attacker-supplied, so this refuses a threshold below 2 or above
/// `participants`, a count that differs from `participants`, a key that does not
/// parse, and one key listed at two indices (which would hand its holder two of
/// the n shares). It does not check the result against a group id; the caller
/// compares `group_id` with the one it was given.
pub fn roster_from_subkeys(
    name: &str,
    threshold: u8,
    participants: u8,
    ordered_subkeys: &[String],
) -> Result<DkgRoster> {
    if threshold < 2 || threshold > participants {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "roster claims threshold {threshold} of {participants}; \
             must satisfy 2 <= threshold <= participants"
        ))));
    }
    if ordered_subkeys.len() != participants as usize {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "roster lists {} subkeys but claims {participants} participants",
            ordered_subkeys.len()
        ))));
    }
    let mut by_index: BTreeMap<u16, PublicKey> = BTreeMap::new();
    let mut distinct: HashSet<PublicKey> = HashSet::new();
    for (i, subkey) in ordered_subkeys.iter().enumerate() {
        let index = i as u16 + 1;
        let pk = parse_pubkey(subkey)?;
        if !distinct.insert(pk) {
            return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
                "roster repeats one pubkey at index {index}; every participant \
                 must hold a distinct key"
            ))));
        }
        by_index.insert(index, pk);
    }
    Ok(DkgRoster {
        threshold,
        participants,
        by_index,
        group_id: frost_group_id(name, threshold, participants, ordered_subkeys),
    })
}

/// Fetch the kind-31101 group announcement(s) for `group_id_hex` and return
/// the first one that authenticates into a valid roster.
///
/// #674: a relay writer can publish decoy kind-31101 events under the same
/// `d` tag (an attacker-chosen, self-signed `created_at` lets them appear
/// newest). We therefore try candidates newest-first and return the first
/// that fully validates via `parse_roster_from_event`, *skipping* any that
/// fail to parse or hash-bind, instead of latest-then-validate. That denies
/// the attacker a griefing DoS where a single junk event buries the honest
/// announcement and aborts the ceremony for everyone.
pub async fn fetch_group_roster(client: &Client, group_id_hex: &str) -> Result<DkgRoster> {
    let filter = Filter::new()
        .kind(Kind::Custom(DKG_KIND_ANNOUNCE))
        .custom_tag(SingleLetterTag::lowercase(Alphabet::D), group_id_hex);

    let events = client
        .fetch_events(filter, std::time::Duration::from_secs(15))
        .await
        .map_err(|e| KeepError::NetworkErr(NetworkError::request(format!("fetch roster: {e}"))))?;

    let mut candidates: Vec<&Event> = events.iter().collect();
    candidates.sort_by_key(|a| std::cmp::Reverse(a.created_at));

    let mut last_err: Option<KeepError> = None;
    for ev in candidates {
        match parse_roster_from_event(ev, group_id_hex) {
            Ok(roster) => return Ok(roster),
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        KeepError::NetworkErr(NetworkError::timeout(
            "no kind-31101 group announcement found for the requested group id \
             (run `keep frost network group-create` first, or point at the relay it was published on)",
        ))
    }))
}

/// Parse and fully validate one kind-31101 announcement into an authenticated
/// roster, requiring its tags to hash-bind to `group_id_hex`. Returns `Err`
/// (so `fetch_group_roster` can skip to the next candidate) on any anomaly:
/// a missing/duplicate/holed p-tag, a missing `threshold`/`participants` tag,
/// an unparseable pubkey, or a group_id hash mismatch. Pure and network-free
/// so it is unit-testable.
///
/// The hash binding is what protects the roster: neither the event's author nor
/// its signature is checked, since anyone may republish the roster a group id
/// commits to and nobody can publish a different one under it.
pub fn parse_roster_from_event(ev: &Event, group_id_hex: &str) -> Result<DkgRoster> {
    let mut threshold: Option<u8> = None;
    let mut participants: Option<u8> = None;
    // 1-indexed participant -> (pubkey, raw string as published). The raw string
    // is kept so we can recompute the group_id preimage byte for byte; index
    // order is imposed below when building `ordered_npubs`.
    let mut by_index: BTreeMap<u16, (PublicKey, String)> = BTreeMap::new();

    for tag in ev.tags.iter() {
        let slice = tag.as_slice();
        let name = match slice.first().map(|s| s.as_str()) {
            Some(n) => n,
            None => continue,
        };
        match name {
            // First occurrence wins so a duplicate garbage tag cannot null a
            // good value; a self-inconsistent candidate just fails hash-bind
            // and is skipped in favor of the next event.
            "threshold" if threshold.is_none() => {
                threshold = slice.get(1).and_then(|v| v.parse::<u8>().ok());
            }
            "participants" if participants.is_none() => {
                participants = slice.get(1).and_then(|v| v.parse::<u8>().ok());
            }
            "p" => {
                if let (Some(npub), Some(idx_str)) = (slice.get(1), slice.get(3)) {
                    let idx: u16 = match idx_str.parse() {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let pk = parse_pubkey(npub)?;
                    if by_index.insert(idx, (pk, npub.clone())).is_some() {
                        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
                            "group announcement has duplicate p-tag for index {idx}"
                        ))));
                    }
                }
            }
            _ => {}
        }
    }

    let threshold = threshold.ok_or_else(|| {
        KeepError::FrostErr(FrostError::invalid_config(
            "group announcement is missing a `threshold` tag".to_string(),
        ))
    })?;
    let participants = participants.ok_or_else(|| {
        KeepError::FrostErr(FrostError::invalid_config(
            "group announcement is missing a `participants` tag".to_string(),
        ))
    })?;
    if by_index.len() != participants as usize {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "group announcement carries {} p-tags but claims {} participants",
            by_index.len(),
            participants,
        ))));
    }
    // Reject rosters with holes: indexes must be exactly 1..=participants.
    // This also imposes index order on the npubs fed to the group_id hash.
    let mut ordered_npubs: Vec<String> = Vec::with_capacity(participants as usize);
    for idx in 1..=participants as u16 {
        let (_, npub) = by_index.get(&idx).ok_or_else(|| {
            KeepError::FrostErr(FrostError::invalid_config(format!(
                "group announcement is missing a p-tag for participant index {idx}"
            )))
        })?;
        ordered_npubs.push(npub.clone());
    }

    // #674: recompute the group_id hash from the announcement's own fields and
    // require it to match the queried `d` tag. This is the strong bind that
    // prevents a relay writer from swapping in a rogue kind-31101 with the same
    // `d` tag but different p-tags (a preimage attack under sha256, infeasible).
    let name = match serde_json::from_str::<serde_json::Value>(&ev.content) {
        Ok(v) => v
            .get("name")
            .and_then(|n| n.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| {
                KeepError::FrostErr(FrostError::invalid_config(
                    "group announcement content is missing a `name` field".to_string(),
                ))
            })?,
        Err(e) => {
            return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
                "group announcement content is not JSON: {e}"
            ))));
        }
    };
    // The announcement is attacker-supplied, so the shape checks (a threshold
    // of 2..=participants, one distinct key per index) run here on the verifying
    // side through the same gate an out-of-band roster passes, not only where
    // our CLI mints a group.
    let roster = roster_from_subkeys(&name, threshold, participants, &ordered_npubs)?;
    let recomputed = hex::encode(roster.group_id);
    if recomputed != group_id_hex {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "group announcement id {recomputed} does not match the queried d-tag {group_id_hex}; \
             refusing a roster that does not bind to the requested group"
        ))));
    }
    Ok(roster)
}

/// Verify (threshold, participants) from the signed announcement match the
/// caller's declared config, and check `our_index` binds to our key in the
/// roster. Fail closed so a peer `(t, n)` mismatch or a device running under
/// the wrong index surfaces before we produce any round1 material.
pub fn require_roster_matches(
    roster: &DkgRoster,
    identity: &Keys,
    threshold: u8,
    participants: u8,
    our_index: u8,
) -> Result<()> {
    if roster.threshold != threshold {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "signed group announcement pins threshold={} but caller declared {threshold}",
            roster.threshold
        ))));
    }
    if roster.participants != participants {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "signed group announcement pins participants={} but caller declared {participants}",
            roster.participants
        ))));
    }
    let expected = roster.expected_pubkey(our_index as u16)?;
    if identity.public_key() != *expected {
        return Err(KeepError::FrostErr(FrostError::invalid_config(format!(
            "our key {} does not match the announced participant at index {our_index} ({})",
            identity.public_key(),
            expected,
        ))));
    }
    Ok(())
}

/// `dkg_mode` tag value marking the software-DKG wire, so a hardware-format
/// event sharing the `d` channel is skipped cleanly rather than mis-parsed.
pub const DKG_MODE_SOFTWARE_V1: &str = "software_v1";

type DkgBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Transport seam for the DKG coordinator: publish one event, and poll for the
/// events matching a filter. keep-cli backs this with a plain nostr `Client`
/// ([`ClientTransport`]); keep-mobile supplies a hardened client (cert pinning,
/// proxy, non-default relay options) in a later phase. Futures are not required
/// to be `Send` — both callers drive the coordinator with `block_on`.
pub trait DkgTransport {
    fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>>;
    fn fetch_events(
        &self,
        filter: Filter,
        timeout: Duration,
    ) -> DkgBoxFuture<'_, Result<Vec<Event>>>;
}

/// Relay options matching the signing path (`node/mod.rs`): reconnect + ping so a
/// phone that drops off Tor recovers, `ban_relay_on_mismatch` so a relay that
/// swaps its advertised info is dropped, and a bounded average latency. The DKG
/// transport and the live signing node share this so the two never drift.
pub fn default_relay_opts() -> RelayOptions {
    RelayOptions::default()
        .reconnect(true)
        .ping(true)
        .retry_interval(Duration::from_secs(10))
        .adjust_retry_interval(true)
        .ban_relay_on_mismatch(true)
        .max_avg_latency(Some(Duration::from_secs(3)))
}

/// Upper bound on live DKG events buffered for one round.
///
/// Strictly greater than [`MAX_DKG_EVENTS_SEEN`], not equal to it. The
/// coordinator aborts on `seen_round.len() > MAX_DKG_EVENTS_SEEN`, counting only
/// events this transport handed it, so a cap at or below that bound makes the
/// abort unsatisfiable: the transport would go quietly deaf and the round would
/// fail as a timeout blaming absent peers instead of reporting the flood. The
/// headroom also covers our own echoed events, which the coordinator discards
/// before counting.
const MAX_BUFFERED_EVENTS: usize = MAX_DKG_EVENTS_SEEN * 2;

/// Enforced at compile time, not by a test: the two were briefly equal, which
/// made the coordinator's `len() > MAX_DKG_EVENTS_SEEN` abort unsatisfiable and
/// turned a reported flood into a silent timeout.
const _: () = assert!(MAX_BUFFERED_EVENTS > MAX_DKG_EVENTS_SEEN);

/// Approximate retained size of a buffered event: content plus every tag value.
/// Tags are the part the content-only accounting missed, and the pinned SDK
/// allows up to 2000 of them per event.
fn event_size(e: &Event) -> usize {
    e.content.len()
        + e.tags
            .iter()
            .map(|t| t.as_slice().iter().map(String::len).sum::<usize>())
            .sum::<usize>()
}

/// How long a single wait on the notification stream blocks before the caller
/// re-checks its deadline and cancellation flag.
const POLL_WAKE: Duration = Duration::from_millis(500);

/// DKG kinds are ephemeral, so a relay forwards an event only to subscribers
/// already listening, and the peer whose package completed a round may have
/// subscribed after every earlier copy of ours went by; its peers stop resending
/// once they move on. So after a round completes, our package goes out again
/// until a relay has accepted [`FINAL_SENDS`] copies [`FINAL_SEND_GAP`] apart,
/// which also outlasts a relay that registers a REQ after a later EVENT or
/// refuses a burst. After [`FINAL_SEND_ATTEMPTS`] passes, or once the round's
/// deadline passes, the round ends anyway: a completed round is never turned
/// into a failure.
const FINAL_SENDS: u32 = 2;
const FINAL_SEND_GAP: Duration = Duration::from_secs(1);
const FINAL_SEND_ATTEMPTS: u32 = 5;

#[derive(Default)]
struct FinalSends {
    accepted: u32,
    attempts: u32,
}

impl FinalSends {
    /// Record one pass's send after the round completed; true once the round
    /// may end, otherwise waits [`FINAL_SEND_GAP`] before the next pass.
    async fn done(&mut self, accepted: bool) -> bool {
        self.attempts += 1;
        self.accepted += u32::from(accepted);
        if self.accepted >= FINAL_SENDS || self.attempts >= FINAL_SEND_ATTEMPTS {
            return true;
        }
        tokio::time::sleep(FINAL_SEND_GAP).await;
        false
    }
}

/// Total buffered event size per round, in bytes, counting tags as well as
/// content. The count cap alone does not bound memory: the pinned SDK sets no
/// per-event size limit (only a 5 MB websocket frame and 2000 tags), so a few
/// thousand maximal events would be tens of gigabytes. Content alone is not
/// enough either, because that budget can be spent entirely on tags. A DKG
/// package is a few KB, so this is generous for the honest path while keeping a
/// hostile relay from exhausting a phone.
const MAX_BUFFERED_BYTES: usize = 16 * 1024 * 1024;

/// A [`DkgTransport`] over a live `nostr_sdk::Client`. The caller connects the
/// client (and applies any relay hardening) before wrapping it.
///
/// DKG kinds are ephemeral (NIP-01 20000-29999), so relays broadcast them to
/// *live* subscribers and never store them. A REQ issued after a peer published
/// therefore returns EOSE with nothing, which is why this cannot be built on
/// `Client::fetch_events`: that exits on EOSE and would only ever see a peer by
/// racing a republish into the instant its subscription happened to be open.
/// Instead we hold a subscription open per round filter and accumulate from the
/// notification stream, the same shape the signing path uses.
pub struct ClientTransport {
    client: Client,
    /// Created before any subscription so no notification is missed.
    notifications: tokio::sync::Mutex<broadcast::Receiver<RelayPoolNotification>>,
    /// Live events for the round currently being collected, bounded by
    /// [`MAX_BUFFERED_EVENTS`] and cleared when the round advances.
    seen: std::sync::Mutex<Vec<Event>>,
    /// The filter `seen` currently holds events for. Rounds are sequential, so a
    /// different filter means the previous round finished and its buffer is
    /// dead weight. Without this the buffer never shrinks: peers republish with
    /// a fresh timestamp (and therefore a fresh event id) on every poll, so
    /// id-dedup does not collapse them and the cap would eventually be reached,
    /// after which the transport silently drops the packages the run is waiting
    /// for.
    buffered_for: std::sync::Mutex<Option<Filter>>,
    /// Round filters already subscribed, kept open for the transport's life.
    subscribed: tokio::sync::Mutex<Vec<Filter>>,
}

impl ClientTransport {
    pub fn new(client: Client) -> Self {
        let notifications = tokio::sync::Mutex::new(client.notifications());
        Self {
            client,
            notifications,
            seen: std::sync::Mutex::new(Vec::new()),
            buffered_for: std::sync::Mutex::new(None),
            subscribed: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Buffer one live event for the current round, applying the cap and
    /// dropping exact repeats. Single insertion point so the cap and the dedupe
    /// rule cannot drift between the drain path and the blocking-recv path.
    fn buffer(&self, filter: &Filter, event: Event) {
        // Only buffer what the round actually asked for. Subscriptions from
        // earlier rounds are never closed, so without this the kind-21102 and
        // kind-21103 streams keep arriving during confirm and spend the single
        // shared cap on events no one will read, starving the round in progress.
        if !filter.match_event(&event, MatchEventOptions::new()) {
            return;
        }
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if seen.len() >= MAX_BUFFERED_EVENTS || seen.iter().any(|e| e.id == event.id) {
            return;
        }
        let used: usize = seen.iter().map(event_size).sum();
        if used.saturating_add(event_size(&event)) > MAX_BUFFERED_BYTES {
            return;
        }
        // The relay pool skips this check for any event claiming an id it has
        // already verified, so a relay can alter an event it delivered before.
        if event.verify().is_err() {
            tracing::warn!("Ignoring a DKG event that does not match its signature");
            return;
        }
        seen.push(event);
    }

    /// Drop the previous round's events when collection moves to a new filter.
    ///
    /// Without this the buffer only ever grows: peers rebuild and resend their
    /// package on every poll with a fresh timestamp, so each repeat is a
    /// distinct event id that id-dedupe cannot collapse. In a large group that
    /// reaches the cap on the honest path alone, and a full buffer is worse than
    /// a slow one because the transport then silently drops the very packages
    /// the round is waiting on and fails as a timeout blaming absent peers.
    /// Rounds are strictly sequential, so a filter change means the previous
    /// round is done and its events are dead weight.
    fn retarget(&self, filter: &Filter) {
        let mut current = self.buffered_for.lock().unwrap_or_else(|p| p.into_inner());
        if current.as_ref() != Some(filter) {
            self.seen.lock().unwrap_or_else(|p| p.into_inner()).clear();
            *current = Some(filter.clone());
        }
    }

    /// Move every notification currently queued into `seen`. Never blocks.
    fn drain_pending(&self, filter: &Filter, rx: &mut broadcast::Receiver<RelayPoolNotification>) {
        use tokio::sync::broadcast::error::TryRecvError;
        loop {
            match rx.try_recv() {
                Ok(RelayPoolNotification::Event { event, .. }) => self.buffer(filter, *event),
                Ok(_) => continue,
                // Lagged means the buffer overflowed; keep draining what remains
                // rather than treating it as end-of-stream.
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty) | Err(TryRecvError::Closed) => return,
            }
        }
    }

    /// Events buffered so far that satisfy `filter`.
    fn matching(&self, filter: &Filter) -> Vec<Event> {
        let opts = MatchEventOptions::new();
        self.seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|e| filter.match_event(e, opts))
            .cloned()
            .collect()
    }

    /// Build a hardened client over `relays` and wrap it for the DKG coordinator
    /// (§7). Routes through the configured loopback SOCKS `proxy` when set and
    /// applies [`default_relay_opts`] (the same reconnect/ping/ban-on-mismatch
    /// profile the signing node uses), then connects and waits (bounded) for at
    /// least one relay to reach `Connected`.
    ///
    /// The caller pre-verifies and pins each relay's TLS certificate before this
    /// (keep-mobile's `verify_and_pin_relays`); this only opens the connections.
    /// The caller MUST [`disconnect`](Self::disconnect) on every exit path — the
    /// nostr `Client`/`RelayPool` have no `Drop` cleanup, so an early return that
    /// skips it leaks the websocket.
    pub async fn connect_hardened(
        keys: &Keys,
        relays: &[String],
        proxy: Option<std::net::SocketAddr>,
    ) -> Result<Self> {
        Self::connect_hardened_pinned(keys, relays, proxy, None).await
    }

    /// As [`Self::connect_hardened`], but with the SPKI pin enforced inside the
    /// TLS handshake of the sockets that carry the ceremony, rather than only
    /// on the caller's pre-flight probe.
    pub async fn connect_hardened_pinned(
        keys: &Keys,
        relays: &[String],
        proxy: Option<std::net::SocketAddr>,
        pinning: Option<crate::TlsPinning>,
    ) -> Result<Self> {
        let client = crate::pinned_transport::build_client(keys, proxy, pinning)
            .map_err(|e| KeepError::NetworkErr(NetworkError::relay(e.to_string())))?;

        let relay_opts = crate::pinned_transport::with_proxy(default_relay_opts(), proxy);
        for relay in relays {
            client
                .pool()
                .add_relay(relay, relay_opts.clone())
                .await
                .map_err(|e| {
                    KeepError::NetworkErr(NetworkError::relay(format!("add relay {relay}: {e}")))
                })?;
        }
        client.connect().await;

        let connected = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let any_connected = client
                    .relays()
                    .await
                    .values()
                    .any(|r| matches!(r.status(), RelayStatus::Connected));
                if any_connected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        if connected.is_err() {
            // The client has no Drop cleanup, so tear down the websocket tasks
            // spawned by connect() before returning rather than leaking them.
            client.disconnect().await;
            return Err(KeepError::NetworkErr(NetworkError::timeout(
                "waiting for relay connection",
            )));
        }

        Ok(Self::new(client))
    }

    /// Tear down the relay connections. Call on every exit path of a DKG run
    /// (success, error, cancel) since the client has no `Drop` cleanup (§7).
    pub async fn disconnect(&self) {
        self.client.disconnect().await;
    }
}

impl DkgTransport for ClientTransport {
    fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let output = self
                .client
                .send_event(event)
                .await
                .map_err(|e| KeepError::NetworkErr(NetworkError::publish(e.to_string())))?;
            crate::node::require_accepted(&output)
                .map_err(|e| KeepError::NetworkErr(NetworkError::publish(e)))
        })
    }

    /// Return every event seen so far matching `filter`, waiting up to `timeout`
    /// for at least one if none have arrived. Opens a durable subscription for
    /// `filter` on first use and leaves it open, because the DKG kinds are
    /// ephemeral and a relay only ever delivers them to a subscriber that is
    /// already listening.
    fn fetch_events(
        &self,
        filter: Filter,
        timeout: Duration,
    ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
        Box::pin(async move {
            {
                let mut subscribed = self.subscribed.lock().await;
                if !subscribed.iter().any(|f| f == &filter) {
                    // `None` opts: no auto-close, so it stays open across polls.
                    self.client
                        .subscribe(filter.clone(), None)
                        .await
                        .map_err(|e| KeepError::NetworkErr(NetworkError::request(e.to_string())))?;
                    subscribed.push(filter.clone());
                }
            }

            self.retarget(&filter);

            let deadline = Instant::now() + timeout;
            loop {
                {
                    let mut rx = self.notifications.lock().await;
                    self.drain_pending(&filter, &mut rx);
                }
                let matched = self.matching(&filter);
                if !matched.is_empty() {
                    return Ok(matched);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(Vec::new());
                }
                // Wait for the next notification rather than spinning; a publish
                // by a peer wakes us immediately.
                let mut rx = self.notifications.lock().await;
                match tokio::time::timeout(remaining.min(POLL_WAKE), rx.recv()).await {
                    Ok(Ok(RelayPoolNotification::Event { event, .. })) => {
                        self.buffer(&filter, *event)
                    }
                    // The pool dropped its sender, so no further event can ever
                    // arrive on this receiver. Returning what we have beats
                    // spinning on an instantly-returning `recv` until the
                    // deadline; the caller retries and surfaces a timeout.
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        return Ok(self.matching(&filter))
                    }
                    // Lagged also returns immediately. We may have missed
                    // notifications, so yield briefly instead of spinning; the
                    // next drain picks up whatever is still queued, and peers
                    // republish each round so a missed package comes back.
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                        drop(rx);
                        tokio::time::sleep(POLL_WAKE.min(remaining)).await;
                    }
                    // Timed out waiting, or a non-event notification: loop and
                    // re-evaluate against the deadline.
                    _ => continue,
                }
            }
        })
    }
}

/// Live progress of a DKG run, surfaced to the caller's UI. keep-cli renders it
/// through its `Output`; keep-mobile maps it to `DkgProgressUpdate` over the FFI.
#[derive(Clone, Debug)]
pub enum DkgPhase {
    /// Waiting on peers' round-1 packages. `received` counts distinct authored
    /// peers so far (excluding us); `total` is the number expected.
    Round1 { received: u16, total: u16 },
    /// Waiting on the round-2 shares addressed to this device.
    Round2 { received: u16, total: u16 },
    /// All shares in; running the final key derivation.
    Finalizing,
    /// Broadcasting/collecting the group-key equivocation confirmation.
    Confirming { confirmed: u16, total: u16 },
    /// DKG succeeded; the group key is agreed across all peers.
    Complete { group_pubkey: [u8; 32] },
}

/// Progress sink — the seam replacing keep-cli's `Output` so the round
/// coordination is shared. Not required to be `Send`/`Sync`.
pub trait DkgProgress {
    fn phase(&self, phase: DkgPhase);
}

/// A CertEq success certificate (§6): all `n` participant signatures over the
/// identical §5 transcript, retained so a device that finalized can later
/// convince a peer that timed out to finalize too (Conditional Agreement).
///
/// Each confirmation is a signed kind-21107 event whose author is the
/// roster-pinned key for its index and whose content is the transcript hex, so
/// the set is **transferable**: a timed-out peer verifies every signature
/// against its own roster and finalizes, trusting the certificate rather than
/// the presenter. Success is *collecting* this whole set, not merely observing
/// agreement and moving on — the gap that let device A believe it was in a live
/// group device B never joined.
#[derive(Clone, Debug)]
pub struct DkgCertificate {
    /// The §5 transcript every confirmation signs over.
    pub transcript: [u8; 32],
    /// 1-indexed participant -> its signed kind-21107 confirmation event, this
    /// device's own included, so the certificate carries all `n` signatures.
    pub confirmations: BTreeMap<u16, Event>,
}

impl DkgCertificate {
    /// Hex of the transcript every confirmation must sign over.
    pub fn transcript_hex(&self) -> String {
        hex::encode(self.transcript)
    }

    /// Verify this is a complete CertEq certificate for `roster` (§6): exactly
    /// one confirmation per rostered index `1..=participants`, each a validly
    /// signed kind-21107 event authored by that index's roster-pinned key and
    /// carrying this certificate's transcript hex. This is the check a
    /// timed-out peer runs when a finalized device presents the certificate
    /// later, so it trusts the roster and the signatures — never the presenter.
    pub fn verify(&self, roster: &DkgRoster) -> Result<()> {
        let want = self.transcript_hex();
        if self.confirmations.len() != roster.participants as usize {
            return Err(KeepError::FrostErr(FrostError::dkg(format!(
                "certificate carries {} confirmations but the roster has {} participants",
                self.confirmations.len(),
                roster.participants
            ))));
        }
        for idx in 1..=roster.participants as u16 {
            let ev = self.confirmations.get(&idx).ok_or_else(|| {
                KeepError::FrostErr(FrostError::dkg(format!(
                    "certificate is missing the confirmation for participant index {idx}"
                )))
            })?;
            let expected = roster.expected_pubkey(idx)?;
            if ev.pubkey != *expected {
                return Err(KeepError::FrostErr(FrostError::dkg(format!(
                    "certificate confirmation for index {idx} is authored by {} not the \
                     roster-pinned key {expected}",
                    ev.pubkey
                ))));
            }
            if ev.kind != Kind::Custom(DKG_KIND_CONFIRM) {
                return Err(KeepError::FrostErr(FrostError::dkg(format!(
                    "certificate confirmation for index {idx} is kind {} not the confirm kind",
                    ev.kind
                ))));
            }
            if ev.content.trim() != want {
                return Err(KeepError::FrostErr(FrostError::dkg(format!(
                    "certificate confirmation for index {idx} signs a different transcript than \
                     the certificate's"
                ))));
            }
            ev.verify().map_err(|e| {
                KeepError::CryptoErr(CryptoError::invalid_signature(format!(
                    "certificate confirmation for index {idx}: {e}"
                )))
            })?;
        }
        Ok(())
    }
}

/// What a finalized software DKG hands back: the finalized share plus the
/// retained CertEq certificate (§6). The caller persists the share and keeps the
/// certificate to re-convince any peer that timed out during confirmation.
pub struct DkgOutcome {
    pub result: SoftwareDkgResult,
    pub certificate: DkgCertificate,
}

/// True when `ev` carries the `dkg_mode=software_v1` tag.
fn is_software_v1(ev: &Event) -> bool {
    ev.tags.iter().any(|t| {
        let slice = t.as_slice();
        slice.first().map(|s| s.as_str()) == Some("dkg_mode")
            && slice.get(1).map(|s| s.as_str()) == Some(DKG_MODE_SOFTWARE_V1)
    })
}

fn dkg_failed(failure: DkgFailure) -> KeepError {
    KeepError::FrostErr(FrostError::dkg_failed(failure))
}

/// Decrypt and parse a round 2 share signed by participant `sender_idx`. `None`
/// if it is unreadable or claims another index inside than its signed tag does.
fn open_round2_share(keys: &Keys, ev: &Event, sender_idx: u16) -> Option<SoftwareRound2Wire> {
    // Plaintext carries the peer's secret signing share; scrub it.
    let decrypted =
        Zeroizing::new(nip44::decrypt(keys.secret_key(), &ev.pubkey, &ev.content).ok()?);
    let wire: SoftwareRound2Wire = serde_json::from_str(&decrypted).ok()?;
    if wire.sender_index != sender_idx {
        tracing::warn!(
            tag_index = sender_idx,
            wire_index = wire.sender_index,
            "Rejecting round 2 share: encrypted sender_index disagrees with the signed tag"
        );
        return None;
    }
    Some(wire)
}

/// Read a `u16` value from the first tag named `key`.
fn u16_tag(ev: &Event, key: &str) -> Option<u16> {
    ev.tags.iter().find_map(|t| {
        let slice = t.as_slice();
        if slice.first().map(|s| s.as_str()) == Some(key) {
            slice.get(1).and_then(|s| s.parse::<u16>().ok())
        } else {
            None
        }
    })
}

/// Drive a full relay-mediated software DKG for one participant and return its
/// finalized share. The crypto lives in [`SoftwareDkgSession`]; this moves the
/// round-1/round-2/confirmation packages over `transport`, authenticating every
/// peer against the pre-verified `roster` (§674) and running the equivocation
/// confirmation before returning, so a divergent or missing peer aborts rather
/// than persisting a split keyset. The caller connects the transport, verifies
/// the roster, and persists the returned result.
///
/// `keys` is this device's per-group key (the one the roster pins for
/// `our_index`); it signs every event and performs the round-2 NIP-44 ECDH.
/// `group` is the `d`-tag channel. Each round independently must complete within
/// `timeout` or the run fails with a timeout error.
///
/// `cancel` is polled between relay fetches; a caller that flips it (the mobile
/// UI's cancel button) aborts the run promptly with a cancelled error instead of
/// waiting out the round timeout, so a live session is torn down cleanly rather
/// than left for a `reset` to corrupt (§8/§9).
#[allow(clippy::too_many_arguments)]
pub async fn run_software_dkg(
    session: &mut SoftwareDkgSession,
    transport: &dyn DkgTransport,
    keys: &Keys,
    roster: &DkgRoster,
    group: &str,
    our_index: u16,
    timeout: Duration,
    cancel: &AtomicBool,
    progress: &dyn DkgProgress,
) -> Result<DkgOutcome> {
    let canceled = |others_may_have_finished| {
        dkg_failed(DkgFailure::Canceled {
            others_may_have_finished,
        })
    };
    let missing = |accepted: &dyn Fn(&u16) -> bool| -> Vec<u16> {
        (1..=roster.participants as u16)
            .filter(|idx| *idx != our_index && !accepted(idx))
            .collect()
    };
    let our_pubkey = keys.public_key();
    let started_at = Timestamp::now();
    let expected_peers = (roster.participants as u32).saturating_sub(1);
    let total = expected_peers as u16;

    let base_tags = |content_kind: u16| {
        let d = Tag::custom(TagKind::custom("d"), vec![group.to_string()]);
        let sender = Tag::custom(TagKind::custom("sender_index"), vec![our_index.to_string()]);
        let mode = Tag::custom(
            TagKind::custom("dkg_mode"),
            vec![DKG_MODE_SOFTWARE_V1.to_string()],
        );
        (Kind::Custom(content_kind), d, sender, mode)
    };

    // DKG events (kinds 21101-21107) are ephemeral, so relays never store them:
    // a peer that subscribes after our one-shot publish would never see it. We
    // rebuild and resend our outbound event on every poll iteration with a fresh
    // timestamp (hence a new event id) so relays forward it to late subscribers.
    let build_signed = |content_kind: u16, content: &str, extra: &[Tag]| -> Result<Event> {
        let (kind, d, sender, mode) = base_tags(content_kind);
        let mut builder = EventBuilder::new(kind, content)
            .tag(d)
            .tag(sender)
            .tag(mode);
        for t in extra {
            builder = builder.tag(t.clone());
        }
        builder
            .sign_with_keys(keys)
            .map_err(|e| KeepError::CryptoErr(CryptoError::invalid_signature(e.to_string())))
    };

    // --- Round 1: publish our package, collect the other n-1. ---
    let our_round1 = session
        .round1()
        .map_err(|e| KeepError::FrostErr(FrostError::dkg(format!("round 1: {e}"))))?;
    // §5 transcript: retain every participant's raw round-1 package bytes
    // (ours + peers') so the equivocation confirmation compares the full
    // transcript, not just the derived group key.
    let mut round1_pkgs: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    round1_pkgs.insert(
        our_index,
        hex::decode(&our_round1.package_hex)
            .map_err(|e| KeepError::Runtime(format!("decode our round1 package: {e}")))?,
    );
    let round1_content = serde_json::to_string(&our_round1)
        .map_err(|e| KeepError::Runtime(format!("serialize round1: {e}")))?;
    progress.phase(DkgPhase::Round1 { received: 0, total });

    let round1_filter = Filter::new()
        .kind(Kind::Custom(DKG_KIND_ROUND1))
        .custom_tag(SingleLetterTag::lowercase(Alphabet::D), group.to_string());

    let mut participant_pubkeys: HashMap<u16, PublicKey> = HashMap::new();
    let mut round1_signed_at: HashMap<u16, Timestamp> = HashMap::new();
    let mut round1_done = 0u32;
    let mut seen_round1: HashSet<EventId> = HashSet::new();
    // A round ends only once a relay has accepted our own event too, or a
    // peer still waiting on it would stall after we move on.
    let mut round1_sent = false;
    let mut refused: BTreeMap<u16, String> = BTreeMap::new();
    // Subscribe before our first send so no copy sent to us after it is
    // missed, and finish with FinalSends (see there).
    transport
        .fetch_events(round1_filter.clone(), Duration::ZERO)
        .await?;
    let mut final_sends = FinalSends::default();
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(canceled(false));
        }
        // Each pass re-sends; a refused attempt is retried on the next pass
        // until the round times out.
        let accepted = match transport
            .send_event(&build_signed(DKG_KIND_ROUND1, &round1_content, &[])?)
            .await
        {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "DKG round 1 send failed; retrying");
                false
            }
        };
        round1_sent |= accepted;
        if round1_done >= expected_peers && round1_sent {
            if start.elapsed() > timeout || final_sends.done(accepted).await {
                break;
            }
            continue;
        }
        if start.elapsed() > timeout {
            return Err(dkg_failed(DkgFailure::TimedOut {
                waiting_for: "peer round1 packages",
                missing: missing(&|idx| participant_pubkeys.contains_key(idx)),
                refused,
                send_incomplete: !round1_sent,
                others_may_have_finished: false,
            }));
        }
        let events = transport
            .fetch_events(round1_filter.clone(), Duration::from_secs(5))
            .await?;
        for ev in events.iter() {
            if ev.pubkey == our_pubkey || !seen_round1.insert(ev.id) {
                continue;
            }
            if seen_round1.len() > MAX_DKG_EVENTS_SEEN {
                return Err(KeepError::NetworkErr(NetworkError::request(
                    "too many distinct DKG round1 events; aborting to bound memory".to_string(),
                )));
            }
            if !is_software_v1(ev) {
                continue;
            }
            let wire: SoftwareRound1Wire = match serde_json::from_str(&ev.content) {
                Ok(w) => w,
                Err(_) => {
                    // Only the signed tag says whose this was.
                    if let Some(idx) = u16_tag(ev, "sender_index").filter(|idx| {
                        !participant_pubkeys.contains_key(idx)
                            && roster.authenticates(*idx, &ev.pubkey, "round 1 event")
                    }) {
                        refused
                            .insert(idx, format!("participant {idx} sent an unreadable package"));
                    }
                    continue;
                }
            };
            if wire.sender_index == our_index {
                continue;
            }
            // #674: authenticate against the roster BEFORE touching the state
            // machine so a hostile publisher cannot race an index or force a
            // spurious part2/part3 rejection with malformed data.
            if !roster.authenticates(wire.sender_index, &ev.pubkey, "round 1 event") {
                continue;
            }
            if participant_pubkeys.contains_key(&wire.sender_index) {
                continue;
            }
            // The participant itself runs a DKG that cannot match ours, so
            // waiting out the round cannot help. Keep sending ours a little
            // longer, as after a completed round, so that they see it too.
            // Anyone can republish a package recorded in an earlier run, so one
            // from before this run never ends it. A peer whose clock is behind
            // may stop before it sends a copy that counts, and is then named
            // when the round times out.
            if let Err(e) = session.check_round1_settings(&wire) {
                if ev.created_at < started_at {
                    refused.insert(wire.sender_index, e.to_string());
                    continue;
                }
                let mut final_sends = FinalSends::default();
                loop {
                    let resend = build_signed(DKG_KIND_ROUND1, &round1_content, &[])?;
                    let accepted = transport.send_event(&resend).await.is_ok();
                    if cancel.load(Ordering::Relaxed)
                        || start.elapsed() > timeout
                        || final_sends.done(accepted).await
                    {
                        break;
                    }
                }
                return Err(dkg_failed(e));
            }
            let peer_pkg = match hex::decode(&wire.package_hex) {
                Ok(bytes) => bytes,
                Err(_) => {
                    let idx = wire.sender_index;
                    refused.insert(idx, format!("participant {idx} sent an unreadable package"));
                    continue;
                }
            };
            match session.round1_peer(&wire) {
                Ok(_) => {
                    participant_pubkeys.insert(wire.sender_index, ev.pubkey);
                    round1_signed_at.insert(wire.sender_index, ev.created_at);
                    refused.remove(&wire.sender_index);
                    round1_pkgs.insert(wire.sender_index, peer_pkg);
                    round1_done += 1;
                    progress.phase(DkgPhase::Round1 {
                        received: round1_done as u16,
                        total,
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        index = wire.sender_index,
                        error = %e,
                        "Rejected round 1 package"
                    );
                    refused.insert(wire.sender_index, e.to_string());
                }
            }
        }
        if round1_done < expected_peers || !round1_sent {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    // --- Round 2: publish one encrypted share per recipient, collect ours. ---
    let round2_wires = session
        .round2()
        .map_err(|e| KeepError::FrostErr(FrostError::dkg(format!("round 2: {e}"))))?;
    progress.phase(DkgPhase::Round2 { received: 0, total });
    // Encrypt each recipient's share once; the ciphertext is reused, but the
    // carrying event is rebuilt with a fresh timestamp on every poll below so
    // late peers still receive it (ephemeral events are not stored by relays).
    let mut round2_outbound: Vec<(u16, String)> = Vec::new();
    for (recipient_index, wire) in round2_wires {
        let recipient_pubkey = participant_pubkeys
            .get(&recipient_index)
            .ok_or_else(|| KeepError::FrostErr(FrostError::unknown_participant(recipient_index)))?;
        // Serialized share is secret until nip44 wraps it; scrub the plaintext.
        let payload = Zeroizing::new(
            serde_json::to_string(&wire)
                .map_err(|e| KeepError::Runtime(format!("serialize round2: {e}")))?,
        );
        let encrypted = nip44::encrypt(
            keys.secret_key(),
            recipient_pubkey,
            payload.as_str(),
            nip44::Version::default(),
        )
        .map_err(|e| KeepError::CryptoErr(CryptoError::encryption(e.to_string())))?;
        round2_outbound.push((recipient_index, encrypted));
    }

    let round2_filter = Filter::new()
        .kind(Kind::Custom(DKG_KIND_ROUND2))
        .custom_tag(SingleLetterTag::lowercase(Alphabet::D), group.to_string());
    let mut round2_done = 0u32;
    let mut round2_received: HashSet<u16> = HashSet::new();
    let mut seen_round2: HashSet<EventId> = HashSet::new();
    let mut round2_sent: HashSet<u16> = HashSet::new();
    let mut refused: BTreeMap<u16, String> = BTreeMap::new();
    // Subscribe first and finish with FinalSends, as in round 1.
    transport
        .fetch_events(round2_filter.clone(), Duration::ZERO)
        .await?;
    let mut final_sends = FinalSends::default();
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(canceled(false));
        }
        let mut accepted = true;
        for (recipient_index, encrypted) in round2_outbound.iter() {
            let recipient_tag = Tag::custom(
                TagKind::custom("recipient_index"),
                vec![recipient_index.to_string()],
            );
            match transport
                .send_event(&build_signed(DKG_KIND_ROUND2, encrypted, &[recipient_tag])?)
                .await
            {
                Ok(()) => {
                    round2_sent.insert(*recipient_index);
                }
                Err(e) => {
                    accepted = false;
                    tracing::warn!(error = %e, recipient_index, "DKG round 2 send failed; retrying")
                }
            }
        }
        if round2_done >= expected_peers && round2_sent.len() >= round2_outbound.len() {
            if start.elapsed() > timeout || final_sends.done(accepted).await {
                break;
            }
            continue;
        }
        if start.elapsed() > timeout {
            return Err(dkg_failed(DkgFailure::TimedOut {
                waiting_for: "peer round2 shares",
                missing: missing(&|idx| round2_received.contains(idx)),
                refused,
                send_incomplete: round2_sent.len() < round2_outbound.len(),
                others_may_have_finished: false,
            }));
        }
        let events = transport
            .fetch_events(round2_filter.clone(), Duration::from_secs(5))
            .await?;
        for ev in events.iter() {
            if ev.pubkey == our_pubkey || !seen_round2.insert(ev.id) {
                continue;
            }
            if seen_round2.len() > MAX_DKG_EVENTS_SEEN {
                return Err(KeepError::NetworkErr(NetworkError::request(
                    "too many distinct DKG round2 events; aborting to bound memory".to_string(),
                )));
            }
            if !is_software_v1(ev) || u16_tag(ev, "recipient_index") != Some(our_index) {
                continue;
            }
            // #674/§7: authenticate on the cleartext `sender_index` tag BEFORE the
            // NIP-44 ECDH, so an unroster'd flood costs a cheap tag lookup instead
            // of one ECDH per spam event. The roster is authoritative for who each
            // index is; the inner `sender_index` is re-checked against this
            // authenticated tag below so a peer cannot claim a different index
            // inside the ciphertext than it signed the event as.
            let sender_idx = match u16_tag(ev, "sender_index") {
                Some(i) => i,
                None => continue,
            };
            if !roster.authenticates(sender_idx, &ev.pubkey, "round 2 share") {
                continue;
            }
            let Some(wire) = open_round2_share(keys, ev, sender_idx) else {
                if !round2_received.contains(&sender_idx) {
                    refused.insert(
                        sender_idx,
                        format!("participant {sender_idx} sent an unreadable share"),
                    );
                }
                continue;
            };
            match session.receive_share(&wire) {
                Ok(_) => {
                    round2_done += 1;
                    round2_received.insert(wire.sender_index);
                    refused.remove(&wire.sender_index);
                    progress.phase(DkgPhase::Round2 {
                        received: round2_done as u16,
                        total,
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        index = wire.sender_index,
                        error = %e,
                        "Rejected round 2 share"
                    );
                    // A resent copy of an accepted share is not worth naming.
                    if !round2_received.contains(&wire.sender_index) {
                        refused.insert(wire.sender_index, e.to_string());
                    }
                }
            }
        }
        if round2_done < expected_peers || round2_sent.len() < round2_outbound.len() {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    // --- Finalize + equivocation confirmation (keep-dcnq). ---
    progress.phase(DkgPhase::Finalizing);
    let result = session
        .finalize()
        .map_err(|e| KeepError::FrostErr(FrostError::dkg(format!("finalize: {e}"))))?;

    // round1 packages are broadcast through a single relay with no consistency
    // round, so a malicious relay can hand DIFFERENT round1 sets to different
    // participants. Two victims can even derive the SAME group key from
    // DIFFERENT round1 sets, which a bare group-key compare misses. Every
    // participant instead broadcasts the §5 transcript it derived
    // (authenticated, the relay cannot forge) — which folds in each round-1
    // commitment — and requires all peers to report the SAME transcript; a
    // divergence or a peer that never confirms aborts rather than persisting an
    // inconsistent set.
    let our_transcript = dkg_transcript(
        &roster.group_id,
        roster.threshold,
        roster.participants,
        &roster.by_index,
        &round1_pkgs,
        result.chaincode_commitments.as_ref(),
        &result.group_pubkey,
    )?;
    let our_transcript_hex = hex::encode(our_transcript);
    progress.phase(DkgPhase::Confirming {
        confirmed: 0,
        total,
    });

    let confirm_filter = Filter::new()
        .kind(Kind::Custom(DKG_KIND_CONFIRM))
        .custom_tag(SingleLetterTag::lowercase(Alphabet::D), group.to_string());
    let mut confirmed_indices: HashSet<u16> = HashSet::new();
    // §6: retain each peer's signed confirmation, not just the fact it agreed,
    // so the finalized certificate is transferable to a peer that times out.
    let mut peer_confirmations: BTreeMap<u16, Event> = BTreeMap::new();
    let mut seen_confirm: HashSet<EventId> = HashSet::new();
    let mut refused: BTreeMap<u16, String> = BTreeMap::new();
    let mut confirm_sent = false;
    // A peer can finish once it holds our confirmation, and one a relay did not
    // acknowledge may still have reached it.
    let mut confirm_attempted = false;
    // Subscribe first and finish with FinalSends, as in round 1.
    transport
        .fetch_events(confirm_filter.clone(), Duration::ZERO)
        .await?;
    let aborted = |e: KeepError| {
        dkg_failed(DkgFailure::AbortedAfterConfirming {
            reason: match e {
                KeepError::FrostErr(FrostError::Dkg { message, .. }) => message,
                e => e.to_string(),
            },
        })
    };
    let mut final_sends = FinalSends::default();
    let start = Instant::now();
    loop {
        // Once every confirmation is in and ours is out, peers can finalize
        // with ours, so a cancel no longer drops our share: the final sends
        // finish and the group is kept.
        if cancel.load(Ordering::Relaxed)
            && !(confirmed_indices.len() as u32 >= expected_peers && confirm_sent)
        {
            return Err(canceled(confirm_attempted));
        }
        confirm_attempted = true;
        let accepted = match transport
            .send_event(&build_signed(DKG_KIND_CONFIRM, &our_transcript_hex, &[]).map_err(aborted)?)
            .await
        {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "DKG confirmation send failed; retrying");
                false
            }
        };
        confirm_sent |= accepted;
        if confirmed_indices.len() as u32 >= expected_peers && confirm_sent {
            if start.elapsed() > timeout || final_sends.done(accepted).await {
                break;
            }
            continue;
        }
        if start.elapsed() > timeout {
            return Err(dkg_failed(DkgFailure::TimedOut {
                waiting_for: "peer group-key confirmations (possible relay equivocation)",
                missing: missing(&|idx| confirmed_indices.contains(idx)),
                refused,
                send_incomplete: !confirm_sent,
                others_may_have_finished: true,
            }));
        }
        let events = transport
            .fetch_events(confirm_filter.clone(), Duration::from_secs(5))
            .await
            .map_err(aborted)?;
        for ev in events.iter() {
            if ev.pubkey == our_pubkey || !seen_confirm.insert(ev.id) {
                continue;
            }
            if seen_confirm.len() > MAX_DKG_EVENTS_SEEN {
                return Err(aborted(KeepError::NetworkErr(NetworkError::request(
                    "too many distinct DKG confirm events; aborting to bound memory".to_string(),
                ))));
            }
            if !is_software_v1(ev) {
                continue;
            }
            let sender_idx = match u16_tag(ev, "sender_index") {
                Some(i) => i,
                None => continue,
            };
            if !roster.authenticates(sender_idx, &ev.pubkey, "group-key confirmation") {
                continue;
            }
            let newly_confirmed = match accept_group_key_confirmation(
                &our_transcript_hex,
                sender_idx,
                &ev.content,
                &mut confirmed_indices,
            ) {
                Ok(newly_confirmed) => newly_confirmed,
                // A participant confirms only after its round 1, so one signed
                // before that is from an earlier run and anyone can republish
                // it. Both dates are from that participant's clock, so it does
                // not have to agree with ours.
                Err(_)
                    if round1_signed_at
                        .get(&sender_idx)
                        .is_some_and(|round1| ev.created_at < *round1) =>
                {
                    tracing::warn!(
                        index = sender_idx,
                        "Ignoring a DKG confirmation signed before that participant's round 1"
                    );
                    if !confirmed_indices.contains(&sender_idx) {
                        refused.insert(
                            sender_idx,
                            format!(
                                "a confirmation from participant {sender_idx} that does not match \
                                 was signed before its round 1 package"
                            ),
                        );
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            if newly_confirmed {
                refused.remove(&sender_idx);
                peer_confirmations.insert(sender_idx, ev.clone());
                progress.phase(DkgPhase::Confirming {
                    confirmed: confirmed_indices.len() as u16,
                    total,
                });
            }
        }
        if (confirmed_indices.len() as u32) < expected_peers || !confirm_sent {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    // §6/CertEq: success is holding all `n` signatures over the identical
    // transcript, so fold our own confirmation in and verify the assembled
    // certificate before signalling Complete. Never surface the group as ready
    // without the certificate in hand — that ordering is the fix for a device
    // finalizing into a group a timed-out peer never joined.
    let mut confirmations = peer_confirmations;
    confirmations.insert(
        our_index,
        build_signed(DKG_KIND_CONFIRM, &our_transcript_hex, &[]).map_err(aborted)?,
    );
    let certificate = DkgCertificate {
        transcript: our_transcript,
        confirmations,
    };
    certificate.verify(roster).map_err(aborted)?;

    progress.phase(DkgPhase::Complete {
        group_pubkey: result.group_pubkey,
    });
    Ok(DkgOutcome {
        result,
        certificate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same shape as the node transport's proxy test: a relay reachable
    /// directly must stay unreachable once a proxy is configured, or the
    /// ceremony sockets are dropping the proxy and going direct.
    #[tokio::test]
    async fn a_configured_proxy_reaches_the_dkg_relay_sockets() {
        use crate::test_relay::start_mock_relay;

        let relay = start_mock_relay().await;
        let url = relay.url().await;
        let relays = vec![url.to_string()];
        let keys = Keys::generate();

        let direct = ClientTransport::connect_hardened_pinned(&keys, &relays, None, None)
            .await
            .expect("the mock relay must be reachable without a proxy, or the negative below proves nothing");
        direct.disconnect().await;

        let proxy: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(
            ClientTransport::connect_hardened_pinned(&keys, &relays, Some(proxy), None)
                .await
                .is_err(),
            "connected through a dead proxy, so the ceremony socket ignored it"
        );
    }

    fn make_pubkey(seed: u8) -> (String, PublicKey) {
        let secp = nostr_sdk::secp256k1::Secp256k1::new();
        let sk = nostr_sdk::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
        let (xonly, _) = sk.x_only_public_key(&secp);
        let hex = hex::encode(xonly.serialize());
        (hex.clone(), PublicKey::parse(&hex).unwrap())
    }

    fn make_identity_keys(seed: u8) -> Keys {
        let sk = nostr_sdk::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
        Keys::new(sk.into())
    }

    /// #674: `require_roster_matches` catches every published-vs-caller drift
    /// path: threshold mismatch, participants mismatch, and identity/index
    /// mismatch.
    #[test]
    fn require_roster_matches_catches_every_mismatch() {
        let (_n1, pk1) = make_pubkey(1);
        let (_n2, pk2) = make_pubkey(2);
        let (_n3, pk3) = make_pubkey(3);

        let mut by_index = BTreeMap::new();
        by_index.insert(1, pk1);
        by_index.insert(2, pk2);
        by_index.insert(3, pk3);
        let roster = DkgRoster {
            threshold: 2,
            participants: 3,
            by_index,
            group_id: [0u8; 32],
        };

        let ident1 = make_identity_keys(1);

        // Correct config passes.
        require_roster_matches(&roster, &ident1, 2, 3, 1).unwrap();

        // Threshold mismatch refused.
        assert!(require_roster_matches(&roster, &ident1, 3, 3, 1).is_err());
        // Participants mismatch refused.
        assert!(require_roster_matches(&roster, &ident1, 2, 5, 1).is_err());
        // Wrong index for this identity: identity 1 claims index 2.
        assert!(require_roster_matches(&roster, &ident1, 2, 3, 2).is_err());
        // Out-of-range index refused.
        assert!(require_roster_matches(&roster, &ident1, 2, 3, 42).is_err());
    }

    /// #674: `DkgRoster::authenticates` is the single audited author-binding
    /// gate all four intake paths (hardware/software x round1/round2) funnel
    /// through, so cover its accept/reject branches directly.
    #[test]
    fn authenticates_binds_author_to_the_roster_pinned_index() {
        let (_n1, pk1) = make_pubkey(1);
        let (_n2, pk2) = make_pubkey(2);
        let (_n3, pk3) = make_pubkey(3);
        let mut by_index = BTreeMap::new();
        by_index.insert(1, pk1);
        by_index.insert(2, pk2);
        let roster = DkgRoster {
            threshold: 2,
            participants: 2,
            by_index,
            group_id: [0u8; 32],
        };

        // The pinned pubkey for its own index is accepted.
        assert!(roster.authenticates(1, &pk1, "round 1 event"));
        assert!(roster.authenticates(2, &pk2, "round 2 share"));
        // A roster member authoring for a DIFFERENT index is rejected: a relay
        // writer cannot make participant 2's key speak for index 1.
        assert!(!roster.authenticates(1, &pk2, "round 1 event"));
        // A pubkey not on the roster at all is rejected.
        assert!(!roster.authenticates(2, &pk3, "round 2 share"));
        // An index with no roster entry is rejected (unroster'd sender_index).
        assert!(!roster.authenticates(9, &pk1, "round 1 event"));
    }

    /// #674: `frost_group_id` is the single source of truth shared by
    /// group-create and roster verification, so pin its exact bytes against an
    /// independent inline reference. If either caller drifts, this fails.
    #[test]
    fn frost_group_id_matches_reference() {
        let (npub1, _) = make_pubkey(1);
        let (npub2, _) = make_pubkey(2);
        let (npub3, _) = make_pubkey(3);
        let name = "test-group";
        let npubs = vec![npub1, npub2, npub3];

        // Reference: reproduce the preimage inline, independent of the impl.
        let expected = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"frost-group-id-v3");
            h.update((name.len() as u32).to_be_bytes());
            h.update(name.as_bytes());
            h.update([2u8]);
            h.update([3u8]);
            h.update((npubs.len() as u32).to_be_bytes());
            for n in &npubs {
                // Mirror the canonicalization the hash performs: a pubkey is
                // hashed in its bech32 form whatever encoding it arrived in.
                let c = PublicKey::parse(n).unwrap().to_bech32().unwrap();
                h.update((c.len() as u32).to_be_bytes());
                h.update(c.as_bytes());
            }
            <[u8; 32]>::from(h.finalize())
        };
        assert_eq!(frost_group_id(name, 2, 3, &npubs), expected);
    }

    /// A CLI roster written in bech32 and a mobile roster written in hex
    /// describe the same group, so they must derive the same id. Before
    /// canonicalization they did not, and the two sides silently landed on
    /// different `d`-tag channels and never met.
    #[test]
    fn group_id_is_independent_of_pubkey_encoding() {
        let (_, pk1) = make_pubkey(1);
        let (_, pk2) = make_pubkey(2);
        // `make_pubkey` hands back hex, so bech32 has to be produced explicitly
        // here; comparing hex against hex would pass without canonicalization
        // and prove nothing.
        let hex = vec![pk1.to_hex(), pk2.to_hex()];
        let bech32 = vec![pk1.to_bech32().unwrap(), pk2.to_bech32().unwrap()];
        assert_ne!(hex, bech32, "fixture must actually differ in encoding");
        assert_eq!(
            frost_group_id("g", 2, 2, &bech32),
            frost_group_id("g", 2, 2, &hex)
        );
    }

    fn ev_of_kind(kind: u16, seed: u8, d: &str) -> Event {
        let keys = make_identity_keys(seed);
        EventBuilder::new(Kind::Custom(kind), "x")
            .tag(Tag::custom(TagKind::custom("d"), vec![d.to_string()]))
            .sign_with_keys(&keys)
            .unwrap()
    }

    /// Events for another round must not consume this round's budget. Earlier
    /// subscriptions are never closed, so kind-21102 traffic keeps arriving
    /// during round 2; buffering it would starve the round in progress.
    #[test]
    fn buffer_rejects_events_outside_the_current_filter() {
        let t = ClientTransport::new(Client::new(make_identity_keys(9)));
        let filter = Filter::new()
            .kind(Kind::Custom(DKG_KIND_ROUND2))
            .custom_tag(SingleLetterTag::lowercase(Alphabet::D), "chan");

        t.buffer(&filter, ev_of_kind(DKG_KIND_ROUND1, 1, "chan"));
        assert!(t.matching(&filter).is_empty(), "wrong kind was buffered");

        t.buffer(&filter, ev_of_kind(DKG_KIND_ROUND2, 2, "other-chan"));
        assert!(t.matching(&filter).is_empty(), "wrong channel was buffered");

        let good = ev_of_kind(DKG_KIND_ROUND2, 3, "chan");
        t.buffer(&filter, good.clone());
        assert_eq!(t.matching(&filter).len(), 1, "matching event was dropped");

        // Exact repeats collapse.
        t.buffer(&filter, good);
        assert_eq!(t.matching(&filter).len(), 1, "duplicate id was buffered");
    }

    /// An altered copy of an event is dropped, and does not take the place of
    /// the genuine one that has the same id.
    #[test]
    fn buffer_rejects_an_event_altered_after_signing() {
        let t = ClientTransport::new(Client::new(make_identity_keys(9)));
        let filter = Filter::new()
            .kind(Kind::Custom(DKG_KIND_ROUND1))
            .custom_tag(SingleLetterTag::lowercase(Alphabet::D), "chan");
        let genuine = ev_of_kind(DKG_KIND_ROUND1, 1, "chan");
        let mut altered = genuine.clone();
        altered.pubkey = make_identity_keys(2).public_key();

        t.buffer(&filter, altered);
        assert!(t.matching(&filter).is_empty());
        t.buffer(&filter, genuine.clone());
        assert_eq!(t.matching(&filter), vec![genuine]);
    }

    /// Moving to the next round drops the previous round's events. Without this
    /// the buffer only grows: peers republish with a fresh timestamp each poll,
    /// so id-dedup cannot collapse the repeats.
    #[test]
    fn retarget_clears_the_previous_round() {
        let t = ClientTransport::new(Client::new(make_identity_keys(10)));
        let r1 = Filter::new()
            .kind(Kind::Custom(DKG_KIND_ROUND1))
            .custom_tag(SingleLetterTag::lowercase(Alphabet::D), "chan");
        let r2 = Filter::new()
            .kind(Kind::Custom(DKG_KIND_ROUND2))
            .custom_tag(SingleLetterTag::lowercase(Alphabet::D), "chan");

        t.retarget(&r1);
        t.buffer(&r1, ev_of_kind(DKG_KIND_ROUND1, 1, "chan"));
        assert_eq!(t.matching(&r1).len(), 1);

        t.retarget(&r2);
        assert!(
            t.seen.lock().unwrap().is_empty(),
            "round 1 events survived into round 2"
        );

        // Re-targeting the same filter must NOT clear, or every poll would
        // discard what the round has collected so far.
        t.buffer(&r2, ev_of_kind(DKG_KIND_ROUND2, 2, "chan"));
        t.retarget(&r2);
        assert_eq!(t.matching(&r2).len(), 1, "same-filter retarget cleared");
    }

    /// A frozen vector over fixed inputs. The neighbouring reference test
    /// recomputes the preimage with the same rules as the implementation, so it
    /// silently follows any future change; this one does not. If it fails, the
    /// group id wire format changed and the domain tag must be bumped, because
    /// every published roster binds to this hash.
    #[test]
    fn frost_group_id_is_frozen() {
        let (n1, _) = make_pubkey(1);
        let (n2, _) = make_pubkey(2);
        assert_eq!(
            hex::encode(frost_group_id("frozen", 2, 2, &[n1, n2])),
            "4c476c3803a7c6b8669849756961f5832deb99075a38b6c20aa2d232aba90885",
            "group id preimage changed; bump the domain tag and update this vector"
        );
    }

    /// The v1 preimage concatenated variable-length fields with no delimiter, so
    /// a name could absorb the head of the first pubkey and two different groups
    /// could share an id (and therefore a roster binding). Length prefixes make
    /// the preimage unambiguous.
    #[test]
    fn group_id_is_unambiguous_across_field_boundaries() {
        let a = frost_group_id("ab", 2, 2, &["c".to_string(), "d".to_string()]);
        let b = frost_group_id("a", 2, 2, &["bc".to_string(), "d".to_string()]);
        assert_ne!(
            a, b,
            "a name must not be able to absorb the start of the first pubkey"
        );
    }

    /// Order of npubs matters for the hash (index order): swapping two
    /// participants must change the group_id.
    #[test]
    fn group_id_hash_is_order_sensitive() {
        let (a, _) = make_pubkey(1);
        let (b, _) = make_pubkey(2);
        let id_ab = frost_group_id("g", 2, 2, &[a.clone(), b.clone()]);
        let id_ba = frost_group_id("g", 2, 2, &[b, a]);
        assert_ne!(id_ab, id_ba);
    }

    /// Build a kind-31101 announcement mirroring `cmd_frost_network_group_create`'s
    /// tag layout, signed by an arbitrary key (the roster binds on the hash,
    /// not on who signed the announcement). `d_tag_override` lets a test forge
    /// the `d` tag while leaving the p-tags honest.
    fn build_announcement(
        name: &str,
        threshold: u8,
        participants: u8,
        npubs: &[String],
        d_tag_override: Option<&str>,
    ) -> Event {
        let group_id_hex = hex::encode(frost_group_id(name, threshold, participants, npubs));
        let d_tag = d_tag_override.unwrap_or(&group_id_hex).to_string();
        let mut tags = vec![
            Tag::custom(TagKind::custom("d"), vec![d_tag]),
            Tag::custom(TagKind::custom("threshold"), vec![threshold.to_string()]),
            Tag::custom(
                TagKind::custom("participants"),
                vec![participants.to_string()],
            ),
        ];
        for (i, npub) in npubs.iter().enumerate() {
            tags.push(Tag::custom(
                TagKind::custom("p"),
                vec![npub.clone(), String::new(), (i + 1).to_string()],
            ));
        }
        let content = serde_json::json!({ "name": name, "description": "x" }).to_string();
        let mut builder = EventBuilder::new(Kind::Custom(DKG_KIND_ANNOUNCE), &content);
        for tag in tags {
            builder = builder.tag(tag);
        }
        builder.sign_with_keys(&make_identity_keys(0x42)).unwrap()
    }

    /// #674: an honest announcement parses into a roster that hash-binds to its
    /// own `d` tag.
    #[test]
    fn parse_roster_accepts_honest_announcement() {
        let (n1, pk1) = make_pubkey(1);
        let (n2, pk2) = make_pubkey(2);
        let npubs = vec![n1, n2];
        let group_id = hex::encode(frost_group_id("g", 2, 2, &npubs));
        let ev = build_announcement("g", 2, 2, &npubs, None);

        let roster = parse_roster_from_event(&ev, &group_id).unwrap();
        assert_eq!(roster.threshold, 2);
        assert_eq!(roster.participants, 2);
        assert_eq!(*roster.expected_pubkey(1).unwrap(), pk1);
        assert_eq!(*roster.expected_pubkey(2).unwrap(), pk2);
    }

    /// #674: a decoy announcement whose p-tags do not hash to the queried `d`
    /// tag is rejected (the relay-writer roster-substitution the fix closes).
    #[test]
    fn parse_roster_rejects_hash_mismatch() {
        let (n1, _) = make_pubkey(1);
        let (n2, _) = make_pubkey(2);
        // Honest roster, but the `d` tag claims a different group's id.
        let honest = vec![n1, n2];
        let other = vec![make_pubkey(7).0, make_pubkey(8).0];
        let queried = hex::encode(frost_group_id("g", 2, 2, &other));
        let ev = build_announcement("g", 2, 2, &honest, Some(&queried));

        assert!(parse_roster_from_event(&ev, &queried).is_err());
    }

    /// #674: a duplicate p-tag for the same index is refused (ambiguous roster).
    #[test]
    fn parse_roster_rejects_duplicate_index() {
        let (n1, _) = make_pubkey(1);
        let (n2, _) = make_pubkey(2);
        let npubs = vec![n1.clone(), n2];
        let group_id = hex::encode(frost_group_id("g", 2, 2, &npubs));
        let ev = build_announcement("g", 2, 2, &npubs, Some(&group_id));
        // Append a second p-tag reusing index 1.
        let mut tags: Vec<Tag> = ev.tags.iter().cloned().collect();
        tags.push(Tag::custom(
            TagKind::custom("p"),
            vec![n1, String::new(), "1".to_string()],
        ));
        let mut builder = EventBuilder::new(Kind::Custom(DKG_KIND_ANNOUNCE), &ev.content);
        for tag in tags {
            builder = builder.tag(tag);
        }
        let ev = builder.sign_with_keys(&make_identity_keys(0x42)).unwrap();

        assert!(parse_roster_from_event(&ev, &group_id).is_err());
    }

    /// One key listed at two distinct indices must be refused. Such a roster
    /// hash-binds correctly and authenticates, but it hands the holder of the
    /// repeated key two of the n shares, making a published "2-of-3" spendable
    /// by that party alone. The announcement is attacker-supplied, so this has
    /// to be enforced here on the verifying side, not only where we mint a
    /// group.
    #[test]
    fn parse_roster_rejects_one_pubkey_at_two_indices() {
        let (n1, _) = make_pubkey(1);
        // Both participants are the same key, at indices 1 and 2.
        let npubs = vec![n1.clone(), n1];
        let group_id = hex::encode(frost_group_id("g", 2, 2, &npubs));
        let ev = build_announcement("g", 2, 2, &npubs, Some(&group_id));

        let err = parse_roster_from_event(&ev, &group_id)
            .expect_err("a roster repeating one pubkey must be rejected");
        assert!(
            err.to_string().contains("distinct key"),
            "unexpected error: {err}"
        );
    }

    /// #674: too few p-tags for the claimed `participants` (a short roster) is
    /// refused by the count check.
    #[test]
    fn parse_roster_rejects_short_count() {
        let (n1, _) = make_pubkey(1);
        // Claim 2 participants but publish only index 1.
        let one = vec![n1];
        let ev = build_announcement("g", 2, 2, &one, Some("deadbeef"));
        assert!(parse_roster_from_event(&ev, "deadbeef").is_err());
    }

    /// #674: a roster whose p-tag count matches `participants` but skips an
    /// index (e.g. {1, 3} for participants=2) is refused by the hole check,
    /// not accepted as a partial roster.
    #[test]
    fn parse_roster_rejects_hole() {
        let (n1, _) = make_pubkey(1);
        let (n3, _) = make_pubkey(3);
        let tags = vec![
            Tag::custom(TagKind::custom("d"), vec!["deadbeef".to_string()]),
            Tag::custom(TagKind::custom("threshold"), vec!["2".to_string()]),
            Tag::custom(TagKind::custom("participants"), vec!["2".to_string()]),
            Tag::custom(
                TagKind::custom("p"),
                vec![n1, String::new(), "1".to_string()],
            ),
            Tag::custom(
                TagKind::custom("p"),
                vec![n3, String::new(), "3".to_string()],
            ),
        ];
        let content = serde_json::json!({ "name": "g", "description": "x" }).to_string();
        let mut builder = EventBuilder::new(Kind::Custom(DKG_KIND_ANNOUNCE), &content);
        for tag in tags {
            builder = builder.tag(tag);
        }
        let ev = builder.sign_with_keys(&make_identity_keys(0x42)).unwrap();
        assert!(parse_roster_from_event(&ev, "deadbeef").is_err());
    }

    fn raw_announcement(
        threshold: Option<&str>,
        participants: Option<&str>,
        p_tags: &[(&str, &str)],
        content: &str,
    ) -> Event {
        let mut builder = EventBuilder::new(Kind::Custom(DKG_KIND_ANNOUNCE), content);
        if let Some(t) = threshold {
            builder = builder.tag(Tag::custom(
                TagKind::custom("threshold"),
                vec![t.to_string()],
            ));
        }
        if let Some(n) = participants {
            builder = builder.tag(Tag::custom(
                TagKind::custom("participants"),
                vec![n.to_string()],
            ));
        }
        for (pubkey, index) in p_tags {
            builder = builder.tag(Tag::custom(
                TagKind::custom("p"),
                vec![pubkey.to_string(), String::new(), index.to_string()],
            ));
        }
        builder.sign_with_keys(&make_identity_keys(0x42)).unwrap()
    }

    /// Each malformed announcement is refused by the check that targets it, not
    /// by whichever later check happens to trip.
    #[test]
    fn parse_roster_rejects_each_malformed_announcement() {
        let (n1, _) = make_pubkey(1);
        let (n2, _) = make_pubkey(2);
        let group_id = hex::encode(frost_group_id("g", 2, 2, &[n1.clone(), n2.clone()]));
        let other_id = hex::encode(frost_group_id("other", 2, 2, &[n1.clone(), n2.clone()]));
        let content = serde_json::json!({ "name": "g", "description": "x" }).to_string();
        let honest = [(n1.as_str(), "1"), (n2.as_str(), "2")];
        let non_hex = "zz".repeat(32);

        parse_roster_from_event(
            &raw_announcement(Some("2"), Some("2"), &honest, &content),
            &group_id,
        )
        .expect("the unmodified announcement must parse, or every rejection below is vacuous");

        let cases = [
            (
                "missing threshold",
                raw_announcement(None, Some("2"), &honest, &content),
                group_id.as_str(),
                "missing a `threshold` tag",
            ),
            (
                "unparseable threshold",
                raw_announcement(Some("two"), Some("2"), &honest, &content),
                &group_id,
                "missing a `threshold` tag",
            ),
            (
                "missing participants",
                raw_announcement(Some("2"), None, &honest, &content),
                &group_id,
                "missing a `participants` tag",
            ),
            (
                "unparseable participants",
                raw_announcement(Some("2"), Some("-1"), &honest, &content),
                &group_id,
                "missing a `participants` tag",
            ),
            (
                "non-hex p-tag pubkey",
                raw_announcement(
                    Some("2"),
                    Some("2"),
                    &[(&n1, "1"), (&non_hex, "2")],
                    &content,
                ),
                &group_id,
                "could not parse participant pubkey",
            ),
            (
                "unparseable p-tag index",
                raw_announcement(Some("2"), Some("2"), &[(&n1, "1"), (&n2, "two")], &content),
                &group_id,
                "carries 1 p-tags but claims 2 participants",
            ),
            (
                "content not JSON",
                raw_announcement(Some("2"), Some("2"), &honest, "not json"),
                &group_id,
                "content is not JSON",
            ),
            (
                "content without a name",
                raw_announcement(Some("2"), Some("2"), &honest, r#"{"description":"x"}"#),
                &group_id,
                "missing a `name` field",
            ),
            (
                "queried d-tag of another group",
                raw_announcement(Some("2"), Some("2"), &honest, &content),
                &other_id,
                "does not match the queried d-tag",
            ),
        ];
        for (case, ev, queried, want) in cases {
            let err = match parse_roster_from_event(&ev, queried) {
                Ok(_) => panic!("{case}: accepted a malformed announcement"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains(want), "{case}: wrong rejection: {err}");
        }
    }

    /// A roster handed over out of band pins the same keys and the same group id
    /// as the announcement of that roster would, so a published and an
    /// unpublished run of one group meet on one channel.
    #[test]
    fn a_roster_from_subkeys_matches_the_announced_one() {
        let (n1, pk1) = make_pubkey(1);
        let (n2, pk2) = make_pubkey(2);
        let (n3, pk3) = make_pubkey(3);
        let subkeys = vec![n1, n2, n3];
        let group_id = hex::encode(frost_group_id("g", 2, 3, &subkeys));
        let announced =
            parse_roster_from_event(&build_announcement("g", 2, 3, &subkeys, None), &group_id)
                .unwrap();

        let roster = roster_from_subkeys("g", 2, 3, &subkeys).unwrap();
        assert_eq!(hex::encode(roster.group_id), group_id);
        assert_eq!(roster.group_id, announced.group_id);
        assert_eq!(roster.by_index, announced.by_index);
        assert_eq!((roster.threshold, roster.participants), (2, 3));
        assert_eq!(
            roster.by_index.into_iter().collect::<Vec<_>>(),
            vec![(1, pk1), (2, pk2), (3, pk3)]
        );
    }

    /// The out-of-band list comes from the coordinator, so the checks the
    /// announcement parser makes apply to it too.
    #[test]
    fn a_roster_from_subkeys_refuses_what_an_announcement_would() {
        let (n1, _) = make_pubkey(1);
        let (n2, _) = make_pubkey(2);
        let (n3, _) = make_pubkey(3);
        let two = vec![n1.clone(), n2.clone()];
        let three = vec![n1.clone(), n2, n3];
        let refused = |t: u8, n: u8, keys: &[String]| roster_from_subkeys("g", t, n, keys).is_err();

        assert!(!refused(2, 2, &two));
        assert!(
            refused(1, 2, &two),
            "a threshold of 1 is spendable by one party"
        );
        assert!(refused(3, 2, &two), "a threshold above n can never sign");
        assert!(refused(2, 3, &two), "a short list leaves an index unpinned");
        assert!(refused(2, 2, &three), "a long list pins an index past n");
        assert!(refused(2, 2, &[n1.clone(), "not a key".to_string()]));
        let err = roster_from_subkeys("g", 2, 2, &[n1.clone(), n1]).unwrap_err();
        assert!(
            err.to_string().contains("distinct key"),
            "unexpected error: {err}"
        );
    }

    /// DkgRoster::expected_pubkey refuses out-of-range indexes cleanly.
    #[test]
    fn expected_pubkey_refuses_out_of_range() {
        let (_, pk) = make_pubkey(5);
        let mut by_index = BTreeMap::new();
        by_index.insert(1, pk);
        let roster = DkgRoster {
            threshold: 2,
            participants: 1,
            by_index,
            group_id: [0u8; 32],
        };
        assert!(roster.expected_pubkey(1).is_ok());
        assert!(roster.expected_pubkey(2).is_err());
    }

    #[test]
    fn group_key_confirmation_accepts_matching_and_counts_each_peer_once() {
        let ours = "aabb";
        let mut seen = HashSet::new();
        // A matching peer is counted once.
        assert!(accept_group_key_confirmation(ours, 2, "aabb", &mut seen).unwrap());
        // The same peer confirming again is not double-counted.
        assert!(!accept_group_key_confirmation(ours, 2, "aabb", &mut seen).unwrap());
        // A different peer is counted.
        assert!(accept_group_key_confirmation(ours, 3, "aabb", &mut seen).unwrap());
        assert_eq!(seen.len(), 2);
        // Surrounding whitespace in the wire content does not cause a false abort.
        assert!(accept_group_key_confirmation(ours, 4, "  aabb\n", &mut seen).unwrap());
    }

    #[test]
    fn group_key_confirmation_aborts_on_divergent_key() {
        let ours = "aabb";
        let mut seen = HashSet::new();
        // A peer that derived a different transcript is an equivocation: abort.
        assert_eq!(
            failure(accept_group_key_confirmation(ours, 2, "ccdd", &mut seen)),
            DkgFailure::TranscriptMismatch { participant: 2 }
        );
        // The divergent peer is not counted as confirmed.
        assert!(seen.is_empty());
    }

    /// `(group_id, roster_by_index, round1_pkgs_by_index, chaincode_commitments,
    /// group_pubkey)`.
    type TranscriptFixture = (
        [u8; 32],
        BTreeMap<u16, PublicKey>,
        BTreeMap<u16, Vec<u8>>,
        BTreeMap<u16, [u8; 32]>,
        [u8; 32],
    );

    fn transcript_fixture() -> TranscriptFixture {
        let (_, pk1) = make_pubkey(1);
        let (_, pk2) = make_pubkey(2);
        let mut roster = BTreeMap::new();
        roster.insert(1, pk1);
        roster.insert(2, pk2);
        let mut pkgs = BTreeMap::new();
        pkgs.insert(1u16, vec![0xaa; 40]);
        pkgs.insert(2u16, vec![0xbb; 40]);
        let commitments = [(1u16, [0xc1; 32]), (2u16, [0xc2; 32])].into();
        ([7u8; 32], roster, pkgs, commitments, [9u8; 32])
    }

    /// §5: the transcript pins its exact bytes against an independent inline
    /// reference. If the field order or framing drifts, this fails.
    #[test]
    fn dkg_transcript_matches_reference() {
        let (group_id, roster, pkgs, commits, group_pubkey) = transcript_fixture();
        let got = dkg_transcript(
            &group_id,
            2,
            2,
            &roster,
            &pkgs,
            Some(&commits),
            &group_pubkey,
        )
        .unwrap();

        let expected = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"keep-frost-dkg-transcript-v2");
            h.update(group_id);
            h.update(2u16.to_be_bytes());
            h.update(2u16.to_be_bytes());
            for idx in 1..=2u16 {
                h.update(idx.to_be_bytes());
                h.update(roster.get(&idx).unwrap().as_bytes());
            }
            for idx in 1..=2u16 {
                h.update(Sha256::digest(pkgs.get(&idx).unwrap()));
            }
            h.update([1u8]);
            h.update([0xc1; 32]);
            h.update([0xc2; 32]);
            h.update(group_pubkey);
            <[u8; 32]>::from(h.finalize())
        };
        assert_eq!(got, expected);
    }

    /// §5: same group key but a DIFFERENT round-1 package changes the transcript.
    /// This is the same-key equivocation the bare group-key compare missed.
    #[test]
    fn dkg_transcript_detects_same_key_round1_divergence() {
        let (group_id, roster, pkgs, commits, group_pubkey) = transcript_fixture();
        let base = dkg_transcript(
            &group_id,
            2,
            2,
            &roster,
            &pkgs,
            Some(&commits),
            &group_pubkey,
        )
        .unwrap();

        let mut other = pkgs.clone();
        other.insert(2u16, vec![0xcc; 40]);
        let divergent = dkg_transcript(
            &group_id,
            2,
            2,
            &roster,
            &other,
            Some(&commits),
            &group_pubkey,
        )
        .unwrap();
        assert_ne!(base, divergent);
    }

    /// A relay that shows two participants different chaincode commitments must
    /// split their transcripts, and so must a legacy choice. A partial set
    /// fails closed.
    #[test]
    fn dkg_transcript_binds_every_chaincode_commitment() {
        let (group_id, roster, pkgs, commits, group_pubkey) = transcript_fixture();
        let of = |commits: Option<&BTreeMap<u16, [u8; 32]>>| {
            dkg_transcript(&group_id, 2, 2, &roster, &pkgs, commits, &group_pubkey)
        };
        let base = of(Some(&commits)).unwrap();
        assert_ne!(base, of(None).unwrap());
        for idx in [1u16, 2] {
            let mut other = commits.clone();
            other.insert(idx, [0xdd; 32]);
            assert_ne!(base, of(Some(&other)).unwrap());
            let mut short = commits.clone();
            short.remove(&idx);
            assert!(of(Some(&short)).is_err());
        }
    }

    /// Build a 2-of-2 roster and a matching certificate whose two confirmations
    /// are signed by the roster-pinned keys over `transcript`. Returned with the
    /// roster so tests can tamper with individual confirmations.
    fn cert_fixture(transcript: [u8; 32]) -> (DkgRoster, DkgCertificate) {
        let k1 = make_identity_keys(1);
        let k2 = make_identity_keys(2);
        let mut by_index = BTreeMap::new();
        by_index.insert(1u16, k1.public_key());
        by_index.insert(2u16, k2.public_key());
        let roster = DkgRoster {
            threshold: 2,
            participants: 2,
            by_index,
            group_id: [0u8; 32],
        };
        let hex = hex::encode(transcript);
        let sign = |keys: &Keys| {
            EventBuilder::new(Kind::Custom(DKG_KIND_CONFIRM), &hex)
                .sign_with_keys(keys)
                .unwrap()
        };
        let mut confirmations = BTreeMap::new();
        confirmations.insert(1u16, sign(&k1));
        confirmations.insert(2u16, sign(&k2));
        (
            roster,
            DkgCertificate {
                transcript,
                confirmations,
            },
        )
    }

    /// §6: a certificate carrying all n roster-signed confirmations over the
    /// same transcript verifies — the transferable success case.
    #[test]
    fn certificate_verifies_full_roster_agreement() {
        let (roster, cert) = cert_fixture([0x11; 32]);
        cert.verify(&roster).unwrap();
    }

    /// §6: a missing confirmation (a peer that never signed) is not a complete
    /// certificate, so verification fails rather than presenting partial CertEq.
    #[test]
    fn certificate_rejects_missing_confirmation() {
        let (roster, mut cert) = cert_fixture([0x22; 32]);
        cert.confirmations.remove(&2);
        assert!(cert.verify(&roster).is_err());
    }

    /// §6: a confirmation signed by a key that is not the roster-pinned one for
    /// its index is rejected — a presenter cannot forge agreement from a
    /// non-member (or from the wrong member) to convince a timed-out peer.
    #[test]
    fn certificate_rejects_wrong_author() {
        let transcript = [0x33; 32];
        let (roster, mut cert) = cert_fixture(transcript);
        // Re-sign index 2's confirmation with a non-rostered key.
        let rogue = make_identity_keys(9);
        cert.confirmations.insert(
            2,
            EventBuilder::new(Kind::Custom(DKG_KIND_CONFIRM), hex::encode(transcript))
                .sign_with_keys(&rogue)
                .unwrap(),
        );
        assert!(cert.verify(&roster).is_err());
    }

    /// §6: a confirmation over a DIFFERENT transcript than the certificate's is
    /// rejected — the whole point is all n signed the *identical* transcript.
    #[test]
    fn certificate_rejects_divergent_transcript() {
        let (roster, mut cert) = cert_fixture([0x44; 32]);
        let k2 = make_identity_keys(2);
        cert.confirmations.insert(
            2,
            EventBuilder::new(Kind::Custom(DKG_KIND_CONFIRM), hex::encode([0xaa; 32]))
                .sign_with_keys(&k2)
                .unwrap(),
        );
        assert!(cert.verify(&roster).is_err());
    }

    /// §6: each way a presented certificate can fall short is refused by the
    /// check that targets it: a short or padded set, a confirmation filed under
    /// an unrostered index, the wrong event kind, a different transcript, and a
    /// signature that does not verify.
    #[test]
    fn certificate_refuses_each_malformed_confirmation_set() {
        let transcript = [0x55; 32];
        let k2 = make_identity_keys(2);
        let signed = |kind: u16, content: String| {
            EventBuilder::new(Kind::Custom(kind), content)
                .sign_with_keys(&k2)
                .unwrap()
        };
        let (roster, honest) = cert_fixture(transcript);
        honest.verify(&roster).unwrap();

        let mut short = honest.clone();
        short.confirmations.remove(&2);

        let mut padded = honest.clone();
        padded
            .confirmations
            .insert(3, signed(DKG_KIND_CONFIRM, hex::encode(transcript)));

        let mut misfiled = honest.clone();
        let two = misfiled.confirmations.remove(&2).unwrap();
        misfiled.confirmations.insert(3, two);

        let mut wrong_kind = honest.clone();
        wrong_kind
            .confirmations
            .insert(2, signed(DKG_KIND_ROUND1, hex::encode(transcript)));

        let mut other_transcript = honest.clone();
        other_transcript
            .confirmations
            .insert(2, signed(DKG_KIND_CONFIRM, hex::encode([0xbb; 32])));

        let mut forged = honest.clone();
        let real = &honest.confirmations[&2];
        forged.confirmations.insert(
            2,
            Event::new(
                real.id,
                real.pubkey,
                real.created_at,
                real.kind,
                real.tags.iter().cloned(),
                real.content.clone(),
                honest.confirmations[&1].sig,
            ),
        );

        let cases = [
            ("n-1 confirmations", short, "carries 1 confirmations"),
            ("n+1 confirmations", padded, "carries 3 confirmations"),
            (
                "confirmation at an unrostered index",
                misfiled,
                "missing the confirmation for participant index 2",
            ),
            ("non-confirm kind", wrong_kind, "not the confirm kind"),
            (
                "signature over a different transcript",
                other_transcript,
                "signs a different transcript",
            ),
            (
                "signature that does not verify",
                forged,
                "certificate confirmation for index 2: Invalid signature",
            ),
        ];
        for (case, cert, want) in cases {
            let err = match cert.verify(&roster) {
                Ok(()) => panic!("{case}: accepted"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains(want), "{case}: wrong rejection: {err}");
        }
    }

    /// §5: a missing round-1 package for any index fails closed rather than
    /// hashing over a partial set.
    #[test]
    fn dkg_transcript_fails_on_missing_round1_package() {
        let (group_id, roster, pkgs, commits, group_pubkey) = transcript_fixture();
        let mut short = pkgs.clone();
        short.remove(&2);
        assert!(dkg_transcript(
            &group_id,
            2,
            2,
            &roster,
            &short,
            Some(&commits),
            &group_pubkey
        )
        .is_err());
    }

    // ---- Phase 5: in-memory pipeline over a fake DkgTransport (keep-xaj) ----

    use std::sync::{Arc, Mutex as StdMutex};

    /// A shared in-memory relay for CI: every participant publishes to and reads
    /// from one event log, so `run_software_dkg` runs to completion without a
    /// live relay (§4 "transport-injected so it is unit-testable"). Filtering
    /// reuses nostr's own `match_event`, so the kind/`#d` scoping the coordinator
    /// relies on behaves as it would on a real relay.
    #[derive(Clone, Default)]
    struct MeshBus {
        events: Arc<StdMutex<Vec<Event>>>,
    }

    impl MeshBus {
        /// Seed an event that is not produced by any honest run (e.g. an
        /// impostor's forged share) so every fetch observes it.
        fn preload(&self, ev: Event) {
            self.events.lock().unwrap().push(ev);
        }
    }

    /// One participant's view of the shared [`MeshBus`].
    struct MeshTransport {
        bus: MeshBus,
    }

    impl DkgTransport for MeshTransport {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            let event = event.clone();
            Box::pin(async move {
                self.bus.events.lock().unwrap().push(event);
                Ok(())
            })
        }

        fn fetch_events(
            &self,
            filter: Filter,
            _timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            Box::pin(async move {
                let events = self.bus.events.lock().unwrap();
                Ok(events
                    .iter()
                    .filter(|ev| filter.match_event(ev, MatchEventOptions::new()))
                    .cloned()
                    .collect())
            })
        }
    }

    struct NoopProgress;
    impl DkgProgress for NoopProgress {
        fn phase(&self, _phase: DkgPhase) {}
    }

    /// One roster key per 1-indexed participant. The pubkeys are what the roster
    /// pins, so each running session signs with the key its index expects.
    fn mesh_keys(participants: u16) -> Vec<Keys> {
        (1..=participants)
            .map(|i| make_identity_keys(0x30 + i as u8))
            .collect()
    }

    fn mesh_roster(keys: &[Keys], threshold: u8, group_id: [u8; 32]) -> DkgRoster {
        let mut by_index = BTreeMap::new();
        for (i, k) in keys.iter().enumerate() {
            by_index.insert((i + 1) as u16, k.public_key());
        }
        DkgRoster {
            threshold,
            participants: keys.len() as u8,
            by_index,
            group_id,
        }
    }

    /// Drive one participant's full `run_software_dkg` over a shared bus.
    async fn run_party(
        bus: &MeshBus,
        keys: &Keys,
        roster: &DkgRoster,
        group: &str,
        our_index: u16,
        timeout: Duration,
    ) -> Result<DkgOutcome> {
        let mut session = SoftwareDkgSession::init(
            roster.threshold as u16,
            roster.participants as u16,
            our_index,
        )
        .unwrap();
        let transport = MeshTransport { bus: bus.clone() };
        let cancel = AtomicBool::new(false);
        let progress = NoopProgress;
        run_software_dkg(
            &mut session,
            &transport,
            keys,
            roster,
            group,
            our_index,
            timeout,
            &cancel,
            &progress,
        )
        .await
    }

    /// Refuses the first send of each event kind, as a relay rate limit would.
    struct RefuseFirstTransport {
        inner: MeshTransport,
        refused: StdMutex<std::collections::HashSet<u16>>,
    }

    impl DkgTransport for RefuseFirstTransport {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            Box::pin(async move {
                if self.refused.lock().unwrap().insert(event.kind.as_u16()) {
                    return Err(KeepError::NetworkErr(NetworkError::publish(
                        "no relay accepted the event (refused in test)",
                    )));
                }
                self.inner.send_event(event).await
            })
        }

        fn fetch_events(
            &self,
            filter: Filter,
            timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            self.inner.fetch_events(filter, timeout)
        }
    }

    /// A refused send in any round is retried on the next pass instead of
    /// failing the DKG.
    #[tokio::test(start_paused = true)]
    async fn refused_sends_are_retried_until_the_round_completes() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x5c; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);

        let flaky = async {
            let mut session = SoftwareDkgSession::init(2, 2, 1).unwrap();
            let transport = RefuseFirstTransport {
                inner: MeshTransport { bus: bus.clone() },
                refused: StdMutex::new(Default::default()),
            };
            let cancel = AtomicBool::new(false);
            run_software_dkg(
                &mut session,
                &transport,
                &keys[0],
                &roster,
                "g",
                1,
                to,
                &cancel,
                &NoopProgress,
            )
            .await
        };
        let (r1, r2) = tokio::join!(flaky, run_party(&bus, &keys[1], &roster, "g", 2, to));
        let (o1, o2) = (r1.unwrap(), r2.unwrap());
        assert_eq!(o1.result.group_pubkey, o2.result.group_pubkey);
    }

    /// Refuses every send of one event kind.
    struct RefuseKind {
        inner: MeshTransport,
        kind: Kind,
    }

    impl DkgTransport for RefuseKind {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            Box::pin(async move {
                if event.kind == self.kind {
                    return Err(KeepError::NetworkErr(NetworkError::publish("refused")));
                }
                self.inner.send_event(event).await
            })
        }
        fn fetch_events(
            &self,
            filter: Filter,
            timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            self.inner.fetch_events(filter, timeout)
        }
    }

    /// A round that only lacks this device's own accepted send blames no peer.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_says_when_our_own_send_was_never_accepted() {
        for kind in [DKG_KIND_ROUND1, DKG_KIND_ROUND2, DKG_KIND_CONFIRM] {
            let keys = mesh_keys(2);
            let roster = mesh_roster(&keys, 2, [0x65; 32]);
            let bus = MeshBus::default();
            let transport = RefuseKind {
                inner: MeshTransport { bus: bus.clone() },
                kind: Kind::Custom(kind),
            };
            let mut session = SoftwareDkgSession::init(2, 2, 1).unwrap();
            let cancel = AtomicBool::new(false);
            let (r1, _) = tokio::join!(
                run_software_dkg(
                    &mut session,
                    &transport,
                    &keys[0],
                    &roster,
                    "g",
                    1,
                    Duration::from_secs(5),
                    &cancel,
                    &NoopProgress,
                ),
                run_party(&bus, &keys[1], &roster, "g", 2, Duration::from_secs(5)),
            );
            match failure(r1) {
                DkgFailure::TimedOut {
                    missing,
                    send_incomplete,
                    ..
                } => {
                    assert_eq!(missing, Vec::<u16>::new(), "{kind}");
                    assert!(send_incomplete, "{kind}");
                }
                other => panic!("{kind}: {other:?}"),
            }
        }
    }

    /// How the [`EphemeralRelay`] in a test behaves.
    #[derive(Clone, Copy, Debug)]
    struct RelayBehavior {
        /// A REQ takes effect before any later message from the same peer, as
        /// on a relay that processes each connection in order. Otherwise it
        /// takes effect `subscribe_latency` after it was sent, whatever the peer
        /// published meanwhile.
        ordered: bool,
        /// How long a REQ takes to take effect, such as a round trip over Tor.
        subscribe_latency: Duration,
        /// Each delivery to a peer makes the relay refuse that peer's next this
        /// many publishes, as a rate limit on bursts would.
        refuse_after_delivery: u32,
    }

    /// A relay for ephemeral kinds: an event reaches only the participants
    /// subscribed to a matching filter when it is published, and each one keeps
    /// only what matches the filter it is collecting when it drains, as
    /// `ClientTransport` does. An event is not echoed to its author, so a peer
    /// with nothing yet to collect waits in its fetch instead of resending.
    #[derive(Clone)]
    struct EphemeralRelay {
        behavior: RelayBehavior,
        peers: Arc<StdMutex<Vec<Arc<EphemeralPeer>>>>,
    }

    #[derive(Default)]
    struct EphemeralPeer {
        requested: StdMutex<Vec<Filter>>,
        subscribed: StdMutex<Vec<Filter>>,
        inbox: StdMutex<Vec<Event>>,
        collecting: StdMutex<(Option<Filter>, Vec<Event>)>,
        refusals: StdMutex<u32>,
    }

    struct EphemeralTransport {
        relay: EphemeralRelay,
        me: Arc<EphemeralPeer>,
        /// Reach the round of this kind this much later than the others: the
        /// first send or fetch of that kind waits this long.
        late_for: StdMutex<Option<(Kind, Duration)>>,
        /// Set this flag once an event of this kind is collected, as a user
        /// pressing cancel at that moment would.
        cancel_on_collect: Option<(Kind, Arc<AtomicBool>)>,
    }

    impl EphemeralRelay {
        fn new(behavior: RelayBehavior) -> Self {
            Self {
                behavior,
                peers: Arc::default(),
            }
        }

        fn join(&self, late_for: Option<(Kind, Duration)>) -> EphemeralTransport {
            let me = Arc::new(EphemeralPeer::default());
            self.peers.lock().unwrap().push(me.clone());
            EphemeralTransport {
                relay: self.clone(),
                me,
                late_for: StdMutex::new(late_for),
                cancel_on_collect: None,
            }
        }
    }

    impl EphemeralTransport {
        async fn arrive(&self, kind: Kind) {
            let delay = {
                let mut late_for = self.late_for.lock().unwrap();
                match *late_for {
                    Some((k, delay)) if k == kind => {
                        *late_for = None;
                        Some(delay)
                    }
                    _ => None,
                }
            };
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
        }

        fn drain(&self, filter: &Filter) -> Vec<Event> {
            let mut collecting = self.me.collecting.lock().unwrap();
            if collecting.0.as_ref() != Some(filter) {
                *collecting = (Some(filter.clone()), Vec::new());
            }
            for ev in self.me.inbox.lock().unwrap().drain(..) {
                if filter.match_event(&ev, MatchEventOptions::new()) {
                    if let Some((kind, cancel)) = &self.cancel_on_collect {
                        if ev.kind == *kind {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    }
                    collecting.1.push(ev);
                }
            }
            collecting.1.clone()
        }
    }

    impl DkgTransport for EphemeralTransport {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.arrive(event.kind).await;
                {
                    let mut refusals = self.me.refusals.lock().unwrap();
                    if *refusals > 0 {
                        *refusals -= 1;
                        return Err(KeepError::NetworkErr(NetworkError::publish(
                            "rate limited (refused in test)",
                        )));
                    }
                }
                for peer in self.relay.peers.lock().unwrap().iter() {
                    if Arc::ptr_eq(peer, &self.me) {
                        continue;
                    }
                    let listening = peer
                        .subscribed
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|f| f.match_event(event, MatchEventOptions::new()));
                    if listening {
                        peer.inbox.lock().unwrap().push(event.clone());
                        *peer.refusals.lock().unwrap() = self.relay.behavior.refuse_after_delivery;
                    }
                }
                Ok(())
            })
        }

        fn fetch_events(
            &self,
            filter: Filter,
            timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            Box::pin(async move {
                for kind in filter.kinds.iter().flatten() {
                    self.arrive(*kind).await;
                }
                let new = {
                    let mut requested = self.me.requested.lock().unwrap();
                    let new = !requested.contains(&filter);
                    if new {
                        requested.push(filter.clone());
                    }
                    new
                };
                if new {
                    let me = self.me.clone();
                    let latency = self.relay.behavior.subscribe_latency;
                    let register = {
                        let filter = filter.clone();
                        async move {
                            tokio::time::sleep(latency).await;
                            me.subscribed.lock().unwrap().push(filter);
                        }
                    };
                    if self.relay.behavior.ordered {
                        register.await;
                    } else {
                        tokio::spawn(register);
                    }
                }
                let deadline = tokio::time::Instant::now() + timeout;
                loop {
                    let matched = self.drain(&filter);
                    if !matched.is_empty() || tokio::time::Instant::now() >= deadline {
                        return Ok(matched);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
        }
    }

    /// The last participant to reach a round subscribes only then, after its
    /// peers' earlier copies went by, and its own package completes the round
    /// for them. It must still receive theirs, in every round, whether its
    /// peers are idle waiting (2-of-2) or still resending (2-of-3), and whether
    /// the relay registers its REQ in order or late, or refuses a burst.
    #[tokio::test(start_paused = true)]
    async fn a_participant_that_arrives_last_still_completes() {
        let behaviors = [
            RelayBehavior {
                ordered: true,
                subscribe_latency: Duration::from_secs(3),
                refuse_after_delivery: 0,
            },
            RelayBehavior {
                ordered: false,
                subscribe_latency: Duration::from_millis(200),
                refuse_after_delivery: 0,
            },
            RelayBehavior {
                ordered: true,
                subscribe_latency: Duration::from_millis(200),
                refuse_after_delivery: 2,
            },
        ];
        for behavior in behaviors {
            for participants in [2, 3] {
                for kind in [DKG_KIND_ROUND1, DKG_KIND_ROUND2, DKG_KIND_CONFIRM] {
                    late_participant_completes(behavior, participants, Kind::Custom(kind)).await;
                }
            }
        }
    }

    /// Every participant but the last runs on time; the last reaches the round
    /// of `late_kind` 3 s after the others, between two of their resends.
    async fn late_participant_completes(
        behavior: RelayBehavior,
        participants: u16,
        late_kind: Kind,
    ) {
        let keys = mesh_keys(participants);
        let roster = mesh_roster(&keys, 2, [0x5d; 32]);
        let relay = EphemeralRelay::new(behavior);
        let local = tokio::task::LocalSet::new();
        let runs: Vec<_> = (1..=participants)
            .map(|index| {
                let late = (index == participants).then_some((late_kind, Duration::from_secs(3)));
                let transport = relay.join(late);
                let keys = keys[index as usize - 1].clone();
                let roster = roster.clone();
                local.spawn_local(async move {
                    let mut session = SoftwareDkgSession::init(2, participants, index).unwrap();
                    run_software_dkg(
                        &mut session,
                        &transport,
                        &keys,
                        &roster,
                        "g",
                        index,
                        Duration::from_secs(20),
                        &AtomicBool::new(false),
                        &NoopProgress,
                    )
                    .await
                })
            })
            .collect();
        let started = tokio::time::Instant::now();
        let mut outcomes = Vec::new();
        local
            .run_until(async {
                for run in runs {
                    outcomes.push(run.await.unwrap().unwrap_or_else(|e| {
                        panic!("{behavior:?}, {participants} parties, late for {late_kind}: {e}")
                    }));
                }
            })
            .await;
        // The round timeout runs on the wall clock while this test's time is
        // paused, so bound the simulated duration here.
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{behavior:?}, {participants} parties, late for {late_kind}: took {:?}",
            started.elapsed()
        );
        for o in &outcomes {
            assert_eq!(o.result.group_pubkey, outcomes[0].result.group_pubkey);
            o.certificate.verify(&roster).unwrap();
        }
    }

    /// Run a 2-of-2 DKG in which each participant's cancel flag is set when it
    /// collects its first event of `cancel_on`.
    async fn cancel_when_collecting(cancel_on: u16) -> Vec<Result<DkgOutcome>> {
        cancel_when_collecting_with_phases(cancel_on)
            .await
            .into_iter()
            .map(|(result, _)| result)
            .collect()
    }

    #[derive(Default)]
    struct PhaseLog(StdMutex<Vec<DkgPhase>>);
    impl DkgProgress for PhaseLog {
        fn phase(&self, phase: DkgPhase) {
            self.0.lock().unwrap().push(phase);
        }
    }

    /// As [`cancel_when_collecting`], also returning every phase each
    /// participant reported.
    async fn cancel_when_collecting_with_phases(
        cancel_on: u16,
    ) -> Vec<(Result<DkgOutcome>, Vec<DkgPhase>)> {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x5e; 32]);
        let relay = EphemeralRelay::new(RelayBehavior {
            ordered: true,
            subscribe_latency: Duration::from_millis(200),
            refuse_after_delivery: 0,
        });
        let local = tokio::task::LocalSet::new();
        let runs: Vec<_> = (1..=2u16)
            .map(|index| {
                let cancel = Arc::new(AtomicBool::new(false));
                let mut transport = relay.join(None);
                transport.cancel_on_collect = Some((Kind::Custom(cancel_on), cancel.clone()));
                let keys = keys[index as usize - 1].clone();
                let roster = roster.clone();
                local.spawn_local(async move {
                    let mut session = SoftwareDkgSession::init(2, 2, index).unwrap();
                    let log = PhaseLog::default();
                    let result = run_software_dkg(
                        &mut session,
                        &transport,
                        &keys,
                        &roster,
                        "g",
                        index,
                        Duration::from_secs(5),
                        &cancel,
                        &log,
                    )
                    .await;
                    (result, log.0.into_inner().unwrap())
                })
            })
            .collect();
        let mut results = Vec::new();
        local
            .run_until(async {
                for run in runs {
                    results.push(run.await.unwrap());
                }
            })
            .await;
        results
    }

    /// Cancelling before the confirmation round completes aborts the run, and
    /// no participant finalizes (one that did not cancel times out).
    #[tokio::test(start_paused = true)]
    async fn cancel_before_confirmation_completes_aborts() {
        let errors: Vec<String> = cancel_when_collecting(DKG_KIND_ROUND1)
            .await
            .into_iter()
            .map(|r| r.err().expect("no participant may finalize").to_string())
            .collect();
        assert!(errors.iter().any(|e| e.contains("canceled")), "{errors:?}");
    }

    /// Sets the flag when a confirmation is sent, then reports the send refused.
    struct CancelOnConfirm<'c> {
        inner: MeshTransport,
        cancel: &'c AtomicBool,
    }

    impl DkgTransport for CancelOnConfirm<'_> {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            Box::pin(async move {
                if event.kind == Kind::Custom(DKG_KIND_CONFIRM) {
                    self.cancel.store(true, Ordering::Relaxed);
                    return Err(KeepError::NetworkErr(NetworkError::publish("refused")));
                }
                self.inner.send_event(event).await
            })
        }
        fn fetch_events(
            &self,
            filter: Filter,
            timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            self.inner.fetch_events(filter, timeout)
        }
    }

    struct CancelAtConfirming<'c>(&'c AtomicBool);
    impl DkgProgress for CancelAtConfirming<'_> {
        fn phase(&self, phase: DkgPhase) {
            if matches!(phase, DkgPhase::Confirming { .. }) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Others may have finished once our confirmation was sent, even if no relay
    /// acknowledged it, and cannot have before that.
    #[tokio::test(start_paused = true)]
    async fn a_cancel_says_whether_others_may_have_finished() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x64; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(20);
        let (after, before) = (AtomicBool::new(false), AtomicBool::new(false));
        let t1 = CancelOnConfirm {
            inner: MeshTransport { bus: bus.clone() },
            cancel: &after,
        };
        let t2 = MeshTransport { bus };
        let sink = CancelAtConfirming(&before);
        let mut s1 = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let mut s2 = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let (r1, r2) = tokio::join!(
            run_software_dkg(
                &mut s1,
                &t1,
                &keys[0],
                &roster,
                "g",
                1,
                to,
                &after,
                &NoopProgress
            ),
            run_software_dkg(&mut s2, &t2, &keys[1], &roster, "g", 2, to, &before, &sink),
        );
        assert_eq!(
            failure(r1),
            DkgFailure::Canceled {
                others_may_have_finished: true
            }
        );
        assert_eq!(
            failure(r2),
            DkgFailure::Canceled {
                others_may_have_finished: false
            }
        );
    }

    /// Once a participant holds every confirmation and a relay accepted its
    /// own, peers can finalize with it, so a cancel then keeps the group: the
    /// run returns its certificate instead of dropping its share.
    #[tokio::test(start_paused = true)]
    async fn cancel_after_confirmation_completes_keeps_the_group() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x5e; 32]);
        let outcomes: Vec<DkgOutcome> = cancel_when_collecting(DKG_KIND_CONFIRM)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            outcomes[0].result.group_pubkey,
            outcomes[1].result.group_pubkey
        );
        for o in &outcomes {
            o.certificate.verify(&roster).unwrap();
        }
    }

    /// A 2-of-2 DKG runs end to end over the fake transport: both parties agree
    /// on the group key, and each retains a CertEq certificate that verifies
    /// against the shared roster (§6). This is the pipeline backbone the fault
    /// cases below perturb.
    #[tokio::test(start_paused = true)]
    async fn full_pipeline_two_party_completes_and_certificate_verifies() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x5a; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);

        let (r1, r2) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
        );
        let (o1, o2) = (r1.unwrap(), r2.unwrap());

        assert_eq!(o1.result.group_pubkey, o2.result.group_pubkey);
        assert_eq!(o1.certificate.transcript, o2.certificate.transcript);
        assert!(o1.result.wallet_chaincode.is_some());
        assert_eq!(o1.result.wallet_chaincode, o2.result.wallet_chaincode);
        // Each side collected both signatures over the identical transcript, so
        // either certificate is transferable to a peer that never confirmed.
        o1.certificate.verify(&roster).unwrap();
        o2.certificate.verify(&roster).unwrap();
        assert_eq!(o1.certificate.confirmations.len(), 2);
    }

    /// Nothing broadcast in the clear holds a chaincode part or the chaincode,
    /// so knowing the group's public key and every event is not enough to
    /// derive the wallet.
    #[tokio::test(start_paused = true)]
    async fn no_event_shows_the_wallet_chaincode_or_its_parts() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x5f; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);
        let (r1, r2) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
        );
        let chaincode = hex::encode(r1.unwrap().result.wallet_chaincode.unwrap().as_slice());
        r2.unwrap();

        let events = bus.events.lock().unwrap();
        let mut secrets = vec![chaincode];
        for ev in events
            .iter()
            .filter(|ev| ev.kind == Kind::Custom(DKG_KIND_ROUND2))
        {
            let to = u16_tag(ev, "recipient_index").unwrap() as usize - 1;
            let plain = nip44::decrypt(keys[to].secret_key(), &ev.pubkey, &ev.content).unwrap();
            let wire: SoftwareRound2Wire = serde_json::from_str(&plain).unwrap();
            secrets.push(wire.chaincode_part_hex.clone().unwrap());
        }
        for ev in events.iter() {
            let json = ev.as_json();
            assert!(secrets.iter().all(|s| !json.contains(s)), "{json}");
        }
    }

    async fn run_party_with(
        bus: &MeshBus,
        keys: &Keys,
        roster: &DkgRoster,
        our_index: u16,
        wallet_chaincode: keep_core::frost::WalletChaincode,
    ) -> Result<DkgOutcome> {
        let mut session = SoftwareDkgSession::init(2, roster.participants as u16, our_index)
            .unwrap()
            .with_wallet_chaincode(wallet_chaincode);
        run_software_dkg(
            &mut session,
            &MeshTransport { bus: bus.clone() },
            keys,
            roster,
            "g",
            our_index,
            Duration::from_secs(20),
            &AtomicBool::new(false),
            &NoopProgress,
        )
        .await
    }

    /// One participant asking for the legacy chaincode ends the run for both,
    /// each with the reason, well before the round would time out.
    #[tokio::test(start_paused = true)]
    async fn disagreeing_on_the_wallet_chaincode_aborts_both_sides_at_once() {
        use keep_core::frost::WalletChaincode::{Legacy, Random};
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x60; 32]);
        let bus = MeshBus::default();
        let started = tokio::time::Instant::now();
        let (r1, r2) = tokio::join!(
            run_party_with(&bus, &keys[0], &roster, 1, Random),
            run_party_with(&bus, &keys[1], &roster, 2, Legacy),
        );
        assert_eq!(
            failure(r1),
            DkgFailure::PeerChoseLegacyChaincode { participant: 2 }
        );
        assert_eq!(
            failure(r2),
            DkgFailure::OnlyWeChoseLegacyChaincode { participant: 1 }
        );
        assert!(started.elapsed() < Duration::from_secs(30));

        let bus = MeshBus::default();
        let (r1, r2) = tokio::join!(
            run_party_with(&bus, &keys[0], &roster, 1, Legacy),
            run_party_with(&bus, &keys[1], &roster, 2, Legacy),
        );
        for r in [r1, r2] {
            assert!(r.unwrap().result.wallet_chaincode.is_none());
        }
    }

    /// A rostered peer on an older version ends the run with a message naming
    /// it. The same package from outside the roster, or replayed from an
    /// earlier run, changes nothing.
    #[tokio::test(start_paused = true)]
    async fn only_a_rostered_peers_current_version_mismatch_aborts() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x61; 32]);
        let old = |author: &Keys, sent: Timestamp| {
            EventBuilder::new(
                Kind::Custom(DKG_KIND_ROUND1),
                r#"{"software_dkg_version":1,"sender_index":2,"package_hex":"00"}"#,
            )
            .tag(Tag::custom(TagKind::custom("d"), vec!["g".to_string()]))
            .tag(Tag::custom(
                TagKind::custom("dkg_mode"),
                vec![DKG_MODE_SOFTWARE_V1.to_string()],
            ))
            .custom_created_at(sent)
            .sign_with_keys(author)
            .unwrap()
        };
        // Sent while the run is under way, whenever the clock ticks over.
        let during_run = Timestamp::now() + Duration::from_secs(60);
        let just_before = Timestamp::now() - Duration::from_secs(1);
        let to = Duration::from_secs(20);

        let bus = MeshBus::default();
        bus.preload(old(&keys[1], during_run));
        assert_eq!(
            failure(run_party(&bus, &keys[0], &roster, "g", 1, to).await),
            DkgFailure::VersionMismatch {
                participant: 2,
                theirs: 1,
                ours: keep_core::frost::dkg::SOFTWARE_DKG_VERSION,
            }
        );

        for harmless in [
            old(&make_identity_keys(9), during_run),
            old(&keys[1], just_before),
        ] {
            let bus = MeshBus::default();
            bus.preload(harmless);
            let (r1, r2) = tokio::join!(
                run_party(&bus, &keys[0], &roster, "g", 1, to),
                run_party(&bus, &keys[1], &roster, "g", 2, to),
            );
            r1.unwrap();
            r2.unwrap();
        }

        // With nothing newer from that participant, the timeout says why.
        let bus = MeshBus::default();
        bus.preload(old(&keys[1], just_before));
        let to = Duration::from_secs(2);
        match failure(run_party(&bus, &keys[0], &roster, "g", 1, to).await) {
            DkgFailure::TimedOut {
                missing, refused, ..
            } => {
                assert_eq!(missing, vec![2]);
                assert!(refused[&2].contains("runs DKG version 1"), "{refused:?}");
            }
            other => panic!("expected a timeout, got {other:?}"),
        }
    }

    fn failure<T>(result: Result<T>) -> DkgFailure {
        match result {
            Err(KeepError::FrostErr(FrostError::DkgFailed { failure, .. })) => failure,
            Err(other) => panic!("expected a DkgFailure, got {other:?}"),
            Ok(_) => panic!("expected a DkgFailure"),
        }
    }

    /// A participant whose packages cannot be read is named as refused, not as
    /// silent. A stranger's unreadable package names nobody.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_names_a_participant_whose_packages_are_unreadable() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x66; 32]);
        let to = Duration::from_secs(5);
        let event = |author: &Keys, kind: u16, content: &str| {
            let mut builder = EventBuilder::new(Kind::Custom(kind), content);
            for (name, value) in [
                ("d", "g"),
                ("dkg_mode", DKG_MODE_SOFTWARE_V1),
                ("sender_index", "2"),
                ("recipient_index", "1"),
            ] {
                builder = builder.tag(Tag::custom(TagKind::custom(name), vec![value.to_string()]));
            }
            builder.sign_with_keys(author).unwrap()
        };
        let refused = |failure| match failure {
            DkgFailure::TimedOut {
                missing, refused, ..
            } => {
                assert_eq!(missing, vec![2]);
                refused.into_keys().collect::<Vec<u16>>()
            }
            other => panic!("expected a timeout, got {other:?}"),
        };

        let bad_hex = format!(
            r#"{{"software_dkg_version":2,"sender_index":2,"package_hex":"zz","chaincode_commitment_hex":"{}"}}"#,
            "00".repeat(32)
        );
        for (author, content, expected) in [
            (&keys[1], "not json", vec![2]),
            (&keys[1], bad_hex.as_str(), vec![2]),
            (&make_identity_keys(9), "not json", vec![]),
        ] {
            let bus = MeshBus::default();
            bus.preload(event(author, DKG_KIND_ROUND1, content));
            let result = run_party(&bus, &keys[0], &roster, "g", 1, to).await;
            assert_eq!(refused(failure(result)), expected, "{content}");
        }

        let wrong_index = r#"{"software_dkg_version":2,"sender_index":1,"package_hex":"00"}"#;
        for plaintext in [None, Some("not json"), Some(wrong_index)] {
            let content = plaintext.map_or("not encrypted".to_string(), |p| {
                nip44::encrypt(
                    keys[1].secret_key(),
                    &keys[0].public_key(),
                    p,
                    nip44::Version::default(),
                )
                .unwrap()
            });
            let bus = MeshBus::default();
            bus.preload(event(&keys[1], DKG_KIND_ROUND2, &content));
            let transport = SilentIn {
                inner: MeshTransport { bus: bus.clone() },
                kind: Kind::Custom(DKG_KIND_ROUND2),
            };
            let mut session = SoftwareDkgSession::init(2, 2, 2).unwrap();
            let cancel = AtomicBool::new(false);
            let (r1, _) = tokio::join!(
                run_party(&bus, &keys[0], &roster, "g", 1, to),
                run_software_dkg(
                    &mut session,
                    &transport,
                    &keys[1],
                    &roster,
                    "g",
                    2,
                    to,
                    &cancel,
                    &NoopProgress,
                ),
            );
            assert_eq!(refused(failure(r1)), vec![2], "{plaintext:?}");
        }
    }

    /// A replayed package that was refused is forgotten once that participant's
    /// own arrives, and the timeout names only who is still missing.
    #[tokio::test(start_paused = true)]
    async fn a_timeout_does_not_blame_a_participant_that_was_accepted() {
        let keys = mesh_keys(3);
        let roster = mesh_roster(&keys, 2, [0x62; 32]);
        let bus = MeshBus::default();
        let replayed = EventBuilder::new(
            Kind::Custom(DKG_KIND_ROUND1),
            r#"{"software_dkg_version":1,"sender_index":2,"package_hex":"00"}"#,
        )
        .tag(Tag::custom(TagKind::custom("d"), vec!["g".to_string()]))
        .tag(Tag::custom(
            TagKind::custom("dkg_mode"),
            vec![DKG_MODE_SOFTWARE_V1.to_string()],
        ))
        .custom_created_at(Timestamp::now() - Duration::from_secs(30))
        .sign_with_keys(&keys[1])
        .unwrap();
        bus.preload(replayed);
        let to = Duration::from_secs(2);
        let (r1, _) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
        );
        assert_eq!(
            failure(r1),
            DkgFailure::TimedOut {
                waiting_for: "peer round1 packages",
                missing: vec![3],
                refused: BTreeMap::new(),
                send_incomplete: false,
                others_may_have_finished: false,
            }
        );
    }

    /// Phase 5(a): a round-2 share is per-recipient encrypted to the recipient's
    /// roster key (Blocker 1 / §2 G1), so a non-recipient participant cannot
    /// decrypt it even though the ciphertext is broadcast on the shared topic.
    #[tokio::test(start_paused = true)]
    async fn round2_share_is_readable_only_by_its_recipient() {
        let keys = mesh_keys(3);
        let roster = mesh_roster(&keys, 2, [0x5b; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);

        let (r1, r2, r3) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
            run_party(&bus, &keys[2], &roster, "g", 3, to),
        );
        r1.unwrap();
        r2.unwrap();
        r3.unwrap();

        // Pull party 1's round-2 share addressed to party 2 off the wire.
        let events = bus.events.lock().unwrap();
        let share = events
            .iter()
            .find(|ev| {
                ev.kind == Kind::Custom(DKG_KIND_ROUND2)
                    && ev.pubkey == keys[0].public_key()
                    && u16_tag(ev, "recipient_index") == Some(2)
            })
            .expect("party 1 -> party 2 round-2 share");

        // The intended recipient (party 2) recovers the plaintext share.
        assert!(
            nip44::decrypt(keys[1].secret_key(), &keys[0].public_key(), &share.content).is_ok()
        );
        // A rostered non-recipient (party 3) cannot: the share is encrypted to
        // party 2's key, not readable by all as the pre-fix broadcast was.
        assert!(
            nip44::decrypt(keys[2].secret_key(), &keys[0].public_key(), &share.content).is_err()
        );
    }

    /// Phase 5(b): an equivocating insider makes two honest peers derive
    /// divergent §5 transcripts (here via a divergent roster binding, which the
    /// transcript folds in exactly as it folds each round-1 commitment). The
    /// full run must abort at the confirmation step rather than finalize into an
    /// inconsistent group — the equivocation Blocker 2 closes.
    #[tokio::test(start_paused = true)]
    async fn divergent_transcript_aborts_the_full_run() {
        let keys = mesh_keys(2);
        // Same pinned pubkeys (so author checks pass and the rounds complete)
        // but a divergent binding, so the two confirmations sign different
        // transcripts — the same divergence a same-key round-1 equivocation
        // produces downstream.
        let roster_a = mesh_roster(&keys, 2, [0x11; 32]);
        let roster_b = mesh_roster(&keys, 2, [0x22; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);

        let (r1, r2) = tokio::join!(
            run_party(&bus, &keys[0], &roster_a, "g", 1, to),
            run_party(&bus, &keys[1], &roster_b, "g", 2, to),
        );
        // Neither side may believe it finalized a live group the other joined.
        for (r, participant) in [(r1, 2), (r2, 1)] {
            assert_eq!(failure(r), DkgFailure::TranscriptMismatch { participant });
        }
    }

    /// Anyone can republish a confirmation recorded in an earlier run of the
    /// same roster. It does not end a later run, and is named only when that
    /// participant's own never arrives. One signed since its round 1 does.
    #[tokio::test(start_paused = true)]
    async fn a_replayed_confirmation_does_not_end_a_run() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x23; 32]);
        let confirmation = |created_at| {
            [
                ("d", "g"),
                ("dkg_mode", DKG_MODE_SOFTWARE_V1),
                ("sender_index", "2"),
            ]
            .into_iter()
            .fold(
                EventBuilder::new(Kind::Custom(DKG_KIND_CONFIRM), "00".repeat(32)),
                |b, (name, value)| {
                    b.tag(Tag::custom(TagKind::custom(name), vec![value.to_string()]))
                },
            )
            .custom_created_at(created_at)
            .sign_with_keys(&keys[1])
            .unwrap()
        };
        let old = confirmation(Timestamp::now() - Duration::from_secs(30));
        let current = confirmation(Timestamp::now() + Duration::from_secs(30));
        let to = Duration::from_secs(300);

        let bus = MeshBus::default();
        bus.preload(old.clone());
        let (r1, r2) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
        );
        assert_eq!(
            r1.unwrap().result.group_pubkey,
            r2.unwrap().result.group_pubkey
        );

        // The participant's clock is an hour ahead, so a confirmation from its
        // earlier run can carry a date after this run started.
        let bus = MeshBus::default();
        bus.preload(current.clone());
        let ahead = ClockAhead {
            inner: MeshTransport { bus: bus.clone() },
            keys: keys[1].clone(),
        };
        let mut session = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let cancel = AtomicBool::new(false);
        let (r1, r2) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_software_dkg(
                &mut session,
                &ahead,
                &keys[1],
                &roster,
                "g",
                2,
                to,
                &cancel,
                &NoopProgress,
            ),
        );
        r1.unwrap();
        r2.unwrap();

        let bus = MeshBus::default();
        bus.preload(old.clone());
        let silent = SilentIn {
            inner: MeshTransport { bus: bus.clone() },
            kind: Kind::Custom(DKG_KIND_CONFIRM),
        };
        let mut session = SoftwareDkgSession::init(2, 2, 2).unwrap();
        let cancel = AtomicBool::new(false);
        let to = Duration::from_secs(5);
        let (r1, _) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_software_dkg(
                &mut session,
                &silent,
                &keys[1],
                &roster,
                "g",
                2,
                to,
                &cancel,
                &NoopProgress,
            ),
        );
        match failure(r1) {
            DkgFailure::TimedOut {
                missing,
                refused,
                others_may_have_finished: true,
                ..
            } => {
                assert_eq!(missing, vec![2]);
                assert!(refused.into_keys().eq([2]));
            }
            other => panic!("expected a timeout, got {other:?}"),
        }

        let bus = MeshBus::default();
        bus.preload(current);
        let (r1, _) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
        );
        assert_eq!(
            failure(r1),
            DkgFailure::TranscriptMismatch { participant: 2 }
        );

        // Participant 2 confirms after the replay and 3 never does, so only 3
        // is named.
        let keys = mesh_keys(3);
        let roster = mesh_roster(&keys, 2, [0x24; 32]);
        let bus = MeshBus::default();
        bus.preload(old);
        let silent = SilentIn {
            inner: MeshTransport { bus: bus.clone() },
            kind: Kind::Custom(DKG_KIND_CONFIRM),
        };
        let mut session = SoftwareDkgSession::init(2, 3, 3).unwrap();
        let to = Duration::from_secs(5);
        let (r1, _, _) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
            run_software_dkg(
                &mut session,
                &silent,
                &keys[2],
                &roster,
                "g",
                3,
                to,
                &cancel,
                &NoopProgress,
            ),
        );
        match failure(r1) {
            DkgFailure::TimedOut {
                missing, refused, ..
            } => {
                assert_eq!(missing, vec![3]);
                assert!(refused.is_empty(), "{refused:?}");
            }
            other => panic!("expected a timeout, got {other:?}"),
        }
    }

    /// Dates everything it sends an hour ahead.
    struct ClockAhead {
        inner: MeshTransport,
        keys: Keys,
    }

    impl DkgTransport for ClockAhead {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            let dated = EventBuilder::new(event.kind, &event.content)
                .tags(event.tags.clone())
                .custom_created_at(event.created_at + Duration::from_secs(3600))
                .sign_with_keys(&self.keys)
                .unwrap();
            Box::pin(async move { self.inner.send_event(&dated).await })
        }

        fn fetch_events(
            &self,
            filter: Filter,
            timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            self.inner.fetch_events(filter, timeout)
        }
    }

    /// Phase 5(c): a round-2 event authored by a key that is not on the roster
    /// is rejected on the cheap `sender_index`/author check before any NIP-44
    /// ECDH (§7 "author check before decrypt"), so a flooded impostor cannot
    /// derail the run. The honest 2-of-2 still completes on the genuine share.
    #[tokio::test(start_paused = true)]
    async fn non_roster_round2_author_is_rejected_before_decrypt() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x5c; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);

        // An off-roster key forges a round-2 share to party 1, claiming to be
        // participant 2. The ciphertext is validly addressed to party 1, so only
        // the roster author gate — not a decrypt failure — can reject it.
        let impostor = make_identity_keys(0x99);
        let ciphertext = nip44::encrypt(
            impostor.secret_key(),
            &keys[0].public_key(),
            "{\"software_dkg_version\":1,\"sender_index\":2,\"package_hex\":\"00\"}",
            nip44::Version::default(),
        )
        .unwrap();
        let forged = EventBuilder::new(Kind::Custom(DKG_KIND_ROUND2), &ciphertext)
            .tag(Tag::custom(TagKind::custom("d"), vec!["g".to_string()]))
            .tag(Tag::custom(
                TagKind::custom("sender_index"),
                vec!["2".to_string()],
            ))
            .tag(Tag::custom(
                TagKind::custom("dkg_mode"),
                vec![DKG_MODE_SOFTWARE_V1.to_string()],
            ))
            .tag(Tag::custom(
                TagKind::custom("recipient_index"),
                vec!["1".to_string()],
            ))
            .sign_with_keys(&impostor)
            .unwrap();
        bus.preload(forged);

        let (r1, r2) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
        );
        let (o1, o2) = (r1.unwrap(), r2.unwrap());
        // The forged share was ignored; the run finalized on the honest one.
        assert_eq!(o1.result.group_pubkey, o2.result.group_pubkey);
    }

    /// Phase 5(d): the CertEq certificate a finalized device retains is
    /// transferable (§6 Conditional Agreement) — a peer that missed the live
    /// confirmation verifies it against the roster it already holds and accepts
    /// the group, trusting the signatures rather than the presenter. A partial
    /// presentation (a dropped confirmation) is refused.
    #[tokio::test(start_paused = true)]
    async fn certificate_convinces_a_peer_that_missed_confirmation() {
        let keys = mesh_keys(3);
        let roster = mesh_roster(&keys, 2, [0x5d; 32]);
        let bus = MeshBus::default();
        let to = Duration::from_secs(300);

        let (r1, r2, r3) = tokio::join!(
            run_party(&bus, &keys[0], &roster, "g", 1, to),
            run_party(&bus, &keys[1], &roster, "g", 2, to),
            run_party(&bus, &keys[2], &roster, "g", 3, to),
        );
        let cert = r1.unwrap().certificate;
        r2.unwrap();
        r3.unwrap();

        // A peer holding only the (identical) roster finalizes from the
        // presented certificate without having collected any confirmation live.
        cert.verify(&roster).unwrap();
        assert_eq!(cert.confirmations.len(), 3);

        // A certificate missing a signature is not Conditional Agreement and is
        // refused, so a presenter cannot pass off partial CertEq.
        let mut partial = cert.clone();
        partial.confirmations.remove(&3);
        assert!(partial.verify(&roster).is_err());
    }

    /// Cancelling once round 2 is collecting aborts the run before any
    /// participant finalizes a share.
    #[tokio::test(start_paused = true)]
    async fn cancel_during_round2_aborts_before_finalizing() {
        let mut errors = Vec::new();
        for (result, phases) in cancel_when_collecting_with_phases(DKG_KIND_ROUND2).await {
            assert!(
                !phases.iter().any(|p| matches!(p, DkgPhase::Finalizing)),
                "finalized after a round 2 cancel: {phases:?}"
            );
            match result {
                Ok(_) => panic!("a participant completed after a round 2 cancel"),
                Err(e) => errors.push(e.to_string()),
            }
        }
        assert!(errors.iter().any(|e| e.contains("canceled")), "{errors:?}");
    }

    /// `count` distinct events of `kind` on channel `group` from one off-roster
    /// key, each validly signed, since the client transport drops any that is not.
    fn flood(kind: u16, group: &str, count: usize) -> Vec<Event> {
        let keys = make_identity_keys(0x77);
        (0..count)
            .map(|i| {
                EventBuilder::new(Kind::Custom(kind), format!("junk {i}"))
                    .tag(Tag::custom(TagKind::custom("d"), vec![group.to_string()]))
                    .tag(Tag::custom(
                        TagKind::custom("dkg_mode"),
                        vec![DKG_MODE_SOFTWARE_V1.to_string()],
                    ))
                    .sign_with_keys(&keys)
                    .unwrap()
            })
            .collect()
    }

    /// A relay that delivers `flood` on every poll, fed through a real
    /// [`ClientTransport`] buffer so its cap is what the coordinator sees.
    struct FloodedClientTransport {
        inner: ClientTransport,
        flood: Vec<Event>,
    }

    impl DkgTransport for FloodedClientTransport {
        fn send_event<'a>(&'a self, _event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn fetch_events(
            &self,
            filter: Filter,
            _timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            Box::pin(async move {
                self.inner.retarget(&filter);
                for ev in &self.flood {
                    self.inner.buffer(&filter, ev.clone());
                }
                Ok(self.inner.matching(&filter))
            })
        }
    }

    /// One distinct event past [`MAX_DKG_EVENTS_SEEN`], delivered through the
    /// live transport's buffer, aborts the round as a flood. A buffer cap at or
    /// below the bound would hide the flood and fail the round as a timeout.
    #[tokio::test(start_paused = true)]
    async fn a_flood_through_the_client_transport_aborts_rather_than_timing_out() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x60; 32]);
        let transport = FloodedClientTransport {
            inner: ClientTransport::new(Client::new(make_identity_keys(11))),
            flood: flood(DKG_KIND_ROUND1, "g", MAX_DKG_EVENTS_SEEN + 1),
        };
        let mut session = SoftwareDkgSession::init(2, 2, 1).unwrap();
        let result = run_software_dkg(
            &mut session,
            &transport,
            &keys[0],
            &roster,
            "g",
            1,
            Duration::from_secs(2),
            &AtomicBool::new(false),
            &NoopProgress,
        )
        .await;
        let err = match result {
            Ok(_) => panic!("completed with no peer"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("too many distinct DKG round1 events"),
            "flood was not reported as one: {err}"
        );
    }

    /// Resolves after 30 s of wall-clock time. The round timeout runs on the wall
    /// clock while these tests' time is paused, so a guard against a round that
    /// never times out has to as well.
    async fn wall_clock_hang_guard() {
        let wall = Instant::now();
        while wall.elapsed() < Duration::from_secs(30) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Exactly [`MAX_DKG_EVENTS_SEEN`] distinct events is within the bound: the
    /// round keeps waiting for its peer and times out instead of aborting.
    #[tokio::test(start_paused = true)]
    async fn exactly_the_flood_bound_does_not_abort() {
        let keys = mesh_keys(2);
        let roster = mesh_roster(&keys, 2, [0x61; 32]);
        let bus = MeshBus::default();
        for ev in flood(DKG_KIND_ROUND1, "g", MAX_DKG_EVENTS_SEEN) {
            bus.preload(ev);
        }
        let result = tokio::select! {
            r = run_party(&bus, &keys[0], &roster, "g", 1, Duration::from_secs(5)) => r,
            () = wall_clock_hang_guard() => panic!("the round never timed out"),
        };
        let err = match result {
            Ok(_) => panic!("completed with no peer"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("Timeout: waiting for peer round1 packages"),
            "expected a round 1 timeout: {err}"
        );
    }

    /// A flood in any round aborts every participant's run with the flood
    /// error, even though honest peers are present and would otherwise finish.
    #[tokio::test(start_paused = true)]
    async fn a_flood_in_any_round_aborts_the_run() {
        for (kind, round) in [
            (DKG_KIND_ROUND1, "round1"),
            (DKG_KIND_ROUND2, "round2"),
            (DKG_KIND_CONFIRM, "confirm"),
        ] {
            let keys = mesh_keys(2);
            let roster = mesh_roster(&keys, 2, [0x62; 32]);
            let bus = MeshBus::default();
            for ev in flood(kind, "g", MAX_DKG_EVENTS_SEEN + 1) {
                bus.preload(ev);
            }
            let to = Duration::from_secs(300);
            let (r1, r2) = tokio::join!(
                run_party(&bus, &keys[0], &roster, "g", 1, to),
                run_party(&bus, &keys[1], &roster, "g", 2, to),
            );
            let want = format!("too many distinct DKG {round} events");
            for result in [r1, r2] {
                let err = match result {
                    Ok(_) => panic!("{round}: completed through a flood"),
                    Err(e) => e.to_string(),
                };
                assert!(err.contains(&want), "{round}: {err}");
            }
        }
    }

    /// Reports this participant's sends of one kind as accepted but never
    /// delivers them, as a peer that stalls in that round.
    struct SilentIn {
        inner: MeshTransport,
        kind: Kind,
    }

    impl DkgTransport for SilentIn {
        fn send_event<'a>(&'a self, event: &'a Event) -> DkgBoxFuture<'a, Result<()>> {
            if event.kind == self.kind {
                return Box::pin(async { Ok(()) });
            }
            self.inner.send_event(event)
        }

        fn fetch_events(
            &self,
            filter: Filter,
            timeout: Duration,
        ) -> DkgBoxFuture<'_, Result<Vec<Event>>> {
            self.inner.fetch_events(filter, timeout)
        }
    }

    /// A peer that goes silent in any round makes that round time out with an
    /// error naming what it was waiting for, rather than hanging the run.
    #[tokio::test(start_paused = true)]
    async fn a_peer_silent_in_any_round_times_that_round_out() {
        for (kind, waiting) in [
            (DKG_KIND_ROUND1, "waiting for peer round1 packages"),
            (DKG_KIND_ROUND2, "waiting for peer round2 shares"),
            (
                DKG_KIND_CONFIRM,
                "waiting for peer group-key confirmations (possible relay equivocation)",
            ),
        ] {
            let keys = mesh_keys(3);
            let roster = mesh_roster(&keys, 2, [0x63; 32]);
            let bus = MeshBus::default();
            let to = Duration::from_secs(5);
            let silent = async {
                let mut session = SoftwareDkgSession::init(2, 3, 2).unwrap();
                let transport = SilentIn {
                    inner: MeshTransport { bus: bus.clone() },
                    kind: Kind::Custom(kind),
                };
                run_software_dkg(
                    &mut session,
                    &transport,
                    &keys[1],
                    &roster,
                    "g",
                    2,
                    to,
                    &AtomicBool::new(false),
                    &NoopProgress,
                )
                .await
            };
            let result = tokio::select! {
                (r1, _, _) = async { tokio::join!(
                    run_party(&bus, &keys[0], &roster, "g", 1, to),
                    silent,
                    run_party(&bus, &keys[2], &roster, "g", 3, to),
                ) } => r1,
                () = wall_clock_hang_guard() => panic!("{waiting}: the round never timed out"),
            };
            match failure(result) {
                DkgFailure::TimedOut {
                    waiting_for,
                    missing,
                    others_may_have_finished,
                    ..
                } => {
                    assert!(waiting.ends_with(waiting_for), "{waiting}: {waiting_for}");
                    assert_eq!(missing, vec![2], "{waiting}");
                    // Only once our confirmation is out can the peer finish.
                    assert_eq!(others_may_have_finished, kind == DKG_KIND_CONFIRM);
                }
                other => panic!("{waiting}: {other:?}"),
            }
        }
    }
}
