// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
//! Rolling total across approved key-path spends.
//!
//! [`KeySpendPolicy`](crate::KeySpendPolicy) bounds one spend. Nothing bounded
//! how many, so a member that passes the per-spend gate could pass it again
//! immediately: with the group's change address allowlisted, which is what the
//! flag help instructs, repeated spends walk the balance out. The count is not
//! one per block either, since a requester can chain spends of its own change up
//! to whatever the mempool accepts as descendants.
//!
//! The window is rolling rather than per calendar day so it cannot be doubled by
//! straddling a boundary: two maximum spends minutes apart, one at 23:58 and one
//! at 00:01, are one window's worth.
//!
//! It is deliberately NOT keyed on the requester. A requester is always a share
//! holder, so compromising a member yields the identity any per-requester bucket
//! would key on, and the thing being protected is the group's funds rather than
//! any one peer's quota. One total for the node is what actually bounds the
//! loss.
//!
//! What it bounds is signatures issued, not funds at risk. A signature does not
//! expire, so a member can take the full total every window and broadcast every
//! transaction it collected at once: N windows of patience is N totals movable
//! in one block. Read the number as how much this node is willing to have
//! signed per day, not as how much can be taken.
//!
//! It is also a denial-of-service surface that node-local accounting cannot
//! close. `consumed` is summed from prevouts the requester asserts and this node
//! has no chain access to check them, so any share holder can fill the total
//! with one sham request at no cost in real satoshis and stop this node
//! co-signing until the window rolls. Nothing here can distinguish that from an
//! honest large spend; what still holds is the destination allowlist, which
//! bounds where money can go regardless.
//!
//! While running, the clock is [`Instant`], which is monotonic, so no clock
//! change can wind the window back; the cost is that it does not advance while
//! the machine is suspended, which makes the window at least 24 hours of uptime
//! rather than of wall time. That is the conservative direction. Opened with a
//! file ([`KeySpendWindow::open`]), the window is saved on every charge with
//! wall-clock times, the only times that survive a restart, and read back
//! against the wall clock: a saved time after the clock is held a full window,
//! and a clock moved forward while the node was down shortens what is held.
//!
//! What this bounds is THIS node's participation, not the group's spending, and
//! the difference is a factor of however many co-signers there are. A refused
//! request makes the requester fail over to another co-signer, whose window is
//! its own, so a group with two opted-in co-signers each allowing `N` admits
//! `2N` before anything stops. An operator sizing this should divide by the
//! number of co-signers that opt in, and the only way to make it a group total
//! is to agree one across them, which needs state they share rather than state
//! each keeps. The end-to-end test
//! `the_window_bounds_each_co_signer_and_a_requester_can_use_both` pins exactly
//! this, so it is a stated property rather than a surprise.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Txid};
use serde::{Deserialize, Serialize};

/// How many entries the window tracks before it starts merging the older ones.
/// A bound on memory rather than on spending: the total is preserved across a
/// merge, so reaching this changes how precisely the window remembers, never
/// how much it permits.
const MAX_TRACKED_SPENDS: usize = 4096;

/// Larger than a full window's file, so a bigger one is not this format.
const MAX_STATE_FILE_BYTES: u64 = 1 << 20;

const STATE_VERSION: u8 = 1;

/// 2026-01-01. A clock before this has not been set, so a spend charged
/// under it would be saved at a time that ages out on the first restart
/// after the clock is corrected.
const CLOCK_FLOOR: u64 = 1_767_225_600;

#[derive(Clone, Copy, Debug)]
struct Spend {
    at: Instant,
    /// Wall-clock seconds when charged, read then rather than derived from
    /// `at`, since the monotonic clock neither follows a corrected wall clock
    /// nor advances while suspended.
    wall: u64,
    txid: Txid,
    amount: Amount,
}

#[derive(Clone, Debug, Default)]
struct WindowState {
    spends: Vec<Spend>,
}

impl WindowState {
    fn prune(&mut self, cutoff: Option<Instant>) {
        self.spends
            .retain(|s| cutoff.map(|c| s.at >= c).unwrap_or(true));
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedState {
    version: u8,
    spends: Vec<SavedSpend>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedSpend {
    /// Unix seconds.
    at: u64,
    txid: String,
    sats: u64,
}

/// A rolling total of what approved key-path spends consumed, optionally kept
/// in a file so a restart does not empty it.
///
/// The lock lives inside rather than around it, so a caller holding one in a
/// hook does not have to name a lock type to build it, and every check records
/// under the same lock it decided under.
///
/// Deliberately not `Clone`: the hook holds one through an `Arc` and charges
/// every spend against it, so a clone would silently make the accounting
/// per-request and the total unenforceable.
#[derive(Debug)]
pub struct KeySpendWindow {
    window: Duration,
    max_total: Amount,
    state: parking_lot::Mutex<WindowState>,
    path: Option<PathBuf>,
}

/// A day, the interval the window rolls over, matching the daily ceiling
/// keep-mobile's limiter already uses so the two read the same way.
pub const KEY_SPEND_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl KeySpendWindow {
    /// Allow at most `max_total` consumed across any `window`, held in memory
    /// only.
    pub fn new(window: Duration, max_total: Amount) -> Self {
        Self {
            window,
            max_total,
            state: parking_lot::Mutex::new(WindowState::default()),
            path: None,
        }
    }

    /// Allow at most `max_total_sats` across any [`KEY_SPEND_WINDOW`], taking
    /// satoshis so a caller needs neither `bitcoin` nor a lock type to build
    /// one. A zero total refuses every spend.
    pub fn daily(max_total_sats: u64) -> Self {
        Self::new(KEY_SPEND_WINDOW, Amount::from_sat(max_total_sats))
    }

    /// A daily window kept in the file at `path`, loaded from it now and
    /// rewritten on every charge, so a restart resumes the total rather than
    /// emptying it. A charge that cannot be saved is refused.
    ///
    /// A file that cannot be read or parsed is an error rather than an empty
    /// window: treating it as empty would hand out a fresh day's total. A
    /// missing file is a first run and starts empty, unless `missing_starts_full`,
    /// which a node that may have taken over from another one sets: the
    /// window it would have inherited is unknown, so it is taken to be spent
    /// until a full window has passed. That is held in memory only, so each
    /// such start holds a full window from itself and a start that fails
    /// leaves nothing behind.
    ///
    /// Times are saved as wall-clock seconds, which is all that survives a
    /// restart. A saved time after the current clock, as after the clock was
    /// set back, counts as just now, so it is held a full window from here.
    /// The clock moving forward while the node was down shortens what is
    /// held, and nothing local can tell that from time really passing.
    ///
    /// A window that must start full refuses to open while the clock reads
    /// before 2026, since its marker would be saved at a time that ages out
    /// once the clock is set.
    pub fn open(
        path: &Path,
        max_total_sats: u64,
        missing_starts_full: bool,
    ) -> Result<Self, String> {
        let mut window = Self::daily(max_total_sats);
        window.path = Some(path.to_path_buf());
        let (now, now_wall) = (Instant::now(), unix_now());
        let shown = path.display();
        let bytes = match std::fs::File::open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{shown}: {e}")),
            Ok(file) => {
                use std::io::Read;
                let mut bytes = Vec::new();
                file.take(MAX_STATE_FILE_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|e| format!("{shown}: {e}"))?;
                if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
                    return Err(format!("{shown} is larger than a spend window can be"));
                }
                Some(bytes)
            }
        };
        let Some(bytes) = bytes else {
            if missing_starts_full {
                let mut state = window.state.lock();
                if now_wall < CLOCK_FLOOR {
                    return Err(format!(
                        "{shown}: the clock is not set, so the spend window this node may \
                         have taken over cannot be held from now"
                    ));
                }
                state.spends.push(Spend {
                    at: now,
                    wall: now_wall,
                    txid: Txid::from_raw_hash(Hash::all_zeros()),
                    amount: window.max_total,
                });
                // Not saved here but with the first charge: a start that fails
                // before serving then leaves nothing behind, and a restart
                // before any charge holds a full window from itself again.
            }
            return Ok(window);
        };
        let saved: SavedState =
            serde_json::from_slice(&bytes).map_err(|e| format!("{shown}: {e}"))?;
        if saved.version != STATE_VERSION {
            return Err(format!(
                "{shown} is version {}, not {STATE_VERSION}",
                saved.version
            ));
        }
        if saved.spends.len() > MAX_TRACKED_SPENDS {
            return Err(format!("{shown} holds more spends than a window tracks"));
        }
        let mut spends = Vec::with_capacity(saved.spends.len());
        let mut total = Amount::ZERO;
        for s in saved.spends {
            let txid = s
                .txid
                .parse::<Txid>()
                .map_err(|e| format!("{shown}: txid {}: {e}", s.txid))?;
            let amount = Amount::from_sat(s.sats);
            total = total
                .checked_add(amount)
                .ok_or_else(|| format!("{shown}: the saved total overflows"))?;
            // Saved times drop the fraction of a second, so one is taken off
            // the age, holding a spend up to a second longer, never shorter.
            let age = Duration::from_secs(now_wall.saturating_sub(s.at).saturating_sub(1));
            if age > window.window {
                continue;
            }
            // Shortly after boot the monotonic clock may not reach back that
            // far; holding the spend from now is the longer of the two.
            let at = now.checked_sub(age).unwrap_or(now);
            spends.push(Spend {
                at,
                wall: s.at,
                txid,
                amount,
            });
        }
        *window.state.lock() = WindowState { spends };
        Ok(window)
    }

    /// Record transaction `txid` consuming `consumed` against the window and
    /// report whether it fits.
    ///
    /// `false` means refuse the spend, and nothing is recorded in that case: a
    /// refused spend never happened, so it must not count toward the total and
    /// push later honest spends over.
    ///
    /// A txid already inside the window is allowed without being charged again.
    /// A transaction spending several of the group's inputs is one signing
    /// session per input, each reporting the whole transaction's `consumed`, so
    /// charging per session would count one spend N times and make the operator's
    /// total mean less than it says. Charging per transaction is also what makes
    /// the number comparable to the per-spend cap, which is likewise per
    /// transaction.
    pub fn check_and_record(&self, txid: Txid, consumed: Amount) -> bool {
        self.check_and_record_at(txid, consumed, Instant::now())
    }

    /// Time-injectable core of [`check_and_record`], so the window boundary is
    /// directly testable without sleeping.
    pub fn check_and_record_at(&self, txid: Txid, consumed: Amount, now: Instant) -> bool {
        // A configured zero means this node is not spending, which has to hold
        // for a zero-consumption spend too: `total > max_total` alone would let
        // one through, and the answer should not depend on an amount that cannot
        // occur. Matches `KeySpendPolicy`, where a zero cap refuses outright.
        if self.max_total == Amount::ZERO {
            return false;
        }
        let wall = self.wall_of(now);
        if self.path.is_some() && wall < CLOCK_FLOOR {
            tracing::warn!(
                "Refusing to co-sign a key-path spend: the clock is not set, so the spend window \
                 cannot be saved at the right time"
            );
            return false;
        }
        let mut state = self.state.lock();
        let before = self.path.as_ref().map(|_| state.clone());
        match self.record(&mut state, txid, consumed, now, wall) {
            None => return false,
            Some(false) => return true,
            Some(true) => {}
        }
        if let Some(before) = before {
            if let Err(e) = self.save(&state) {
                // An approval the file does not hold would be forgotten on the
                // next restart, which is the reset this file exists to stop.
                tracing::warn!(
                    error = %e,
                    "Refusing to co-sign a key-path spend: the spend window could not be saved"
                );
                *state = before;
                return false;
            }
        }
        true
    }

    /// None when the spend does not fit, otherwise whether the window changed.
    /// `wall` is the wall-clock second of `now`, read once by the caller.
    fn record(
        &self,
        state: &mut WindowState,
        txid: Txid,
        consumed: Amount,
        now: Instant,
        wall: u64,
    ) -> Option<bool> {
        state.prune(now.checked_sub(self.window));
        let spends = &mut state.spends;

        // At capacity, merge the older half into one entry rather than refuse.
        // An entry is nearly free to create: `consumed` is summed from
        // requester-supplied prevouts, so a member can claim a trivial amount
        // and still take a slot, and refusing here would hand it a 24-hour
        // lockout of every honest spend at no cost to itself. Merging keeps the
        // total exactly as conservative while bounding memory. The merged entry
        // takes the NEWEST timestamp of the entries it replaces, so the amount
        // is held at least as long as any of them would have held it, and a
        // zero txid so it matches no transaction and cannot free-pass one.
        // A spend moving nothing out adds nothing to the total, so it takes no
        // slot and costs no write.
        if consumed == Amount::ZERO {
            return Some(false);
        }
        if spends.len() >= MAX_TRACKED_SPENDS {
            let keep_from = spends.len() / 2;
            let first = spends.first().copied();
            let merged = spends[..keep_from].iter().try_fold(
                Spend {
                    at: first.map(|s| s.at).unwrap_or(now),
                    wall: first.map(|s| s.wall).unwrap_or(wall),
                    txid: Txid::from_raw_hash(Hash::all_zeros()),
                    amount: Amount::ZERO,
                },
                |m, s| {
                    Some(Spend {
                        at: m.at.max(s.at),
                        wall: m.wall.max(s.wall),
                        amount: m.amount.checked_add(s.amount)?,
                        ..m
                    })
                },
            )?;
            spends.drain(..keep_from);
            spends.insert(0, merged);
        }

        // What this transaction has already been charged, if the window has seen
        // it. Another input of the same transaction reports the same `consumed`
        // and must not be charged twice.
        let charged = spends
            .iter()
            .position(|s| s.txid == txid)
            .map(|i| (i, spends[i].amount));

        // Only the increase is charged. The prevout amounts `consumed` is summed
        // from are requester-supplied and the txid does not commit to them, so a
        // first request can understate them and be charged the smaller figure.
        // That signature is useless on chain, because the sighash commits to the
        // real amounts, but a second request for the same transaction carrying
        // the true amounts is the one that matters and would otherwise ride in
        // free, with the fee it destroys never counted. Charging the difference
        // keeps "once per transaction" while pricing it at the largest claim.
        let already = charged.map(|(_, amount)| amount).unwrap_or(Amount::ZERO);
        let extra = match consumed.checked_sub(already) {
            // Not more than has been charged, so nothing further is owed.
            None => return Some(false),
            Some(extra) => extra,
        };

        let mut total = extra;
        for s in spends.iter() {
            // Checked: the per-spend cap is an operator value and the window
            // holds many of them, so the sum can leave u64 even when no single
            // spend can. A wrapping total would read as a small one.
            total = total.checked_add(s.amount)?;
        }
        if total > self.max_total {
            return None;
        }
        let spend = Spend {
            at: now,
            wall,
            txid,
            amount: consumed,
        };
        match charged {
            // The timestamp moves with the charge, not only the amount. Leaving
            // it at the understated request's instant would expire the real
            // charge on that clock: seed a transaction at 1 sat, raise it to its
            // true value a second before the window closes, and the whole amount
            // prunes a second later, admitting another one immediately. That is
            // the boundary doubling this design exists to prevent, moved from
            // midnight to the entry's own expiry. Holding the full amount from
            // the latest charge over-retains the part already counted, which is
            // the safe direction.
            Some((i, _)) => spends[i] = spend,
            None => spends.push(spend),
        }
        Some(true)
    }

    /// The wall-clock second of `at`, read from the wall clock now and
    /// offset by how far `at` is from now, which only a test makes nonzero.
    fn wall_of(&self, at: Instant) -> u64 {
        let (now, wall) = (Instant::now(), unix_now());
        if at >= now {
            wall.saturating_add(at.duration_since(now).as_secs())
        } else {
            wall.saturating_sub(now.duration_since(at).as_secs())
        }
    }

    fn save(&self, state: &WindowState) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let saved = SavedState {
            version: STATE_VERSION,
            spends: state
                .spends
                .iter()
                .map(|s| SavedSpend {
                    at: s.wall,
                    txid: s.txid.to_string(),
                    sats: s.amount.to_sat(),
                })
                .collect(),
        };
        let json = serde_json::to_vec(&saved).map_err(|e| e.to_string())?;
        // A rename the directory does not yet hold can be lost to a crash, which
        // would reopen the older total, so that too refuses the charge.
        crate::pin_store::write_private_durable(path, &json).map_err(|e| e.to_string())
    }

    /// What the window currently holds, for logging what is left.
    ///
    /// Prunes first, so it reports the live total rather than one inflated by
    /// spends that have aged out. The sum cannot overflow: every push is gated
    /// on the total staying within `max_total`, a loaded file's total is
    /// checked, and the state is private to this type.
    pub fn recorded(&self) -> Amount {
        let mut state = self.state.lock();
        state.prune(Instant::now().checked_sub(self.window));
        state
            .spends
            .iter()
            .fold(Amount::ZERO, |acc, s| acc + s.amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sats(n: u64) -> Amount {
        Amount::from_sat(n)
    }

    /// A distinct transaction id per `n`, so each test spend is its own
    /// transaction unless it deliberately reuses one.
    fn tx(n: u32) -> Txid {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&n.to_le_bytes());
        Txid::from_byte_array(raw)
    }

    fn window() -> KeySpendWindow {
        KeySpendWindow::new(KEY_SPEND_WINDOW, sats(100_000))
    }

    #[test]
    fn spends_accumulate_until_the_total_is_reached() {
        let now = Instant::now();
        let w = window();
        assert!(w.check_and_record_at(tx(1), sats(60_000), now));
        assert!(w.check_and_record_at(tx(2), sats(40_000), now));
        assert_eq!(w.recorded(), sats(100_000));
        // The next satoshi is over, however small.
        assert!(!w.check_and_record_at(tx(3), sats(1), now));
    }

    // A refused spend must not be recorded. Counting it would let one rejected
    // request consume budget that honest spends then cannot use, which turns the
    // cap into a smaller cap after every refusal.
    #[test]
    fn a_refused_spend_is_not_recorded() {
        let now = Instant::now();
        let w = window();
        assert!(!w.check_and_record_at(tx(1), sats(200_000), now));
        assert_eq!(w.recorded(), Amount::ZERO);
        assert!(w.check_and_record_at(tx(2), sats(100_000), now));
    }

    // A transaction with several of the group's inputs is one signing session
    // per input, each reporting the whole transaction's consumed value. Charging
    // per session would count it N times and make the operator's total mean
    // less than it says, so the same txid is charged once.
    #[test]
    fn one_transaction_is_charged_once_however_many_of_its_inputs_are_signed() {
        let now = Instant::now();
        let w = window();
        assert!(w.check_and_record_at(tx(1), sats(60_000), now));
        // Further inputs of the same transaction, at a different amount and a
        // different instant, so an implementation keyed on either of those
        // rather than on the txid fails here.
        assert!(w.check_and_record_at(tx(1), sats(60_000), now + Duration::from_secs(5)));
        assert!(w.check_and_record_at(tx(1), sats(50_000), now + Duration::from_secs(9)));
        assert_eq!(w.recorded(), sats(60_000), "charged once, not three times");

        // A genuinely different transaction is still charged.
        assert!(w.check_and_record_at(tx(2), sats(40_000), now));
        assert!(!w.check_and_record_at(tx(3), sats(1), now));
    }

    // The amounts a spend reports come from prevouts the requester supplies, and
    // the txid does not commit to them, so the first request for a transaction
    // can understate what it consumes. That signature is useless on chain, since
    // the sighash commits to the real amounts, and the request that matters is
    // the second one carrying the true figures. Charging only the increase
    // prices the transaction at its largest claim while still charging it once.
    #[test]
    fn a_later_request_for_the_same_transaction_is_charged_the_difference() {
        let now = Instant::now();
        let w = window();
        // Understated: claims to consume what it pays out, so no fee.
        assert!(w.check_and_record_at(tx(1), sats(10_000), now));
        assert_eq!(w.recorded(), sats(10_000));

        // The same transaction with the true amounts, 90 000 more.
        assert!(w.check_and_record_at(tx(1), sats(100_000), now));
        assert_eq!(
            w.recorded(),
            sats(100_000),
            "the window holds the larger claim, not the first one"
        );

        // And the budget is genuinely gone, rather than only appearing to be.
        assert!(!w.check_and_record_at(tx(2), sats(1), now));
    }

    // The boundary doubling the rolling design exists to prevent, by way of the
    // increase: seed a transaction cheaply, raise it to its true amount just
    // before the window closes, and if the entry still expires on the first
    // request's clock the whole amount leaves at once and another full spend
    // fits seconds later. The charge has to carry the later instant.
    #[test]
    fn raising_a_charge_also_moves_when_it_expires() {
        let start = Instant::now();
        let day = KEY_SPEND_WINDOW;
        let w = window();

        // A cheap seed, then the true amount a second before the window closes.
        assert!(w.check_and_record_at(tx(1), sats(1), start));
        let late = start + day - Duration::from_secs(1);
        assert!(w.check_and_record_at(tx(1), sats(100_000), late));

        // A second after the seed's window would have closed, the real charge is
        // still held, so a second full spend does not fit.
        let after_seed_expiry = start + day + Duration::from_secs(1);
        assert!(!w.check_and_record_at(tx(2), sats(100_000), after_seed_expiry));
        assert_eq!(w.recorded(), sats(100_000));

        // It frees a day after the charge that raised it, not a day after the
        // seed.
        assert!(w.check_and_record_at(tx(3), sats(100_000), late + day + Duration::from_secs(1)));
    }

    // The increase has to fit, not merely be recorded: a second request whose
    // true amount would exceed the total is refused, and the smaller charge it
    // already made stays as it was.
    #[test]
    fn an_increase_that_does_not_fit_is_refused_without_raising_the_charge() {
        let now = Instant::now();
        let w = window();
        assert!(w.check_and_record_at(tx(1), sats(10_000), now));
        assert!(w.check_and_record_at(tx(2), sats(80_000), now));
        // tx(1) truly consumes 30 000, which would put the total at 110 000.
        assert!(!w.check_and_record_at(tx(1), sats(30_000), now));
        assert_eq!(
            w.recorded(),
            sats(90_000),
            "the refused increase is not kept"
        );
    }

    // An entry costs almost nothing to create, so refusing at capacity would
    // hand any member a free lockout of every honest spend until entries age
    // out. Merging the older half keeps the total identical and memory bounded.
    #[test]
    fn at_capacity_entries_merge_instead_of_locking_the_window() {
        let now = Instant::now();
        let w = KeySpendWindow::new(KEY_SPEND_WINDOW, sats(u64::MAX));
        for i in 0..MAX_TRACKED_SPENDS as u32 {
            assert!(
                w.check_and_record_at(tx(i), sats(1), now + Duration::from_millis(u64::from(i))),
                "entry {i} must be admitted"
            );
        }
        let before = w.recorded();
        assert_eq!(before, sats(MAX_TRACKED_SPENDS as u64));

        // The next distinct transaction is admitted rather than refused, and the
        // total is preserved across the merge.
        let next = now + Duration::from_secs(1);
        assert!(
            w.check_and_record_at(tx(99_999), sats(5), next),
            "a full window must still admit a spend that fits the total"
        );
        assert_eq!(w.recorded(), before + sats(5));
    }

    // The point of rolling: budget returns gradually as individual spends age
    // out, rather than all at once on a boundary that can be straddled.
    #[test]
    fn budget_returns_only_as_spends_age_out() {
        let start = Instant::now();
        let day = Duration::from_secs(24 * 60 * 60);
        let w = window();
        assert!(w.check_and_record_at(tx(1), sats(100_000), start));
        // One second before the window closes, still full.
        assert!(!w.check_and_record_at(tx(2), sats(1), start + day - Duration::from_secs(1)));
        // Once that spend has aged out, the whole budget is available again.
        assert!(w.check_and_record_at(tx(3), sats(100_000), start + day + Duration::from_secs(1)));
    }

    #[test]
    fn spends_inside_the_window_are_summed_not_compared_individually() {
        let start = Instant::now();
        let w = window();
        // Each is comfortably under the total on its own.
        for i in 0..4u32 {
            assert!(w.check_and_record_at(
                tx(i),
                sats(25_000),
                start + Duration::from_secs(u64::from(i) * 60)
            ));
        }
        assert!(!w.check_and_record_at(tx(9), sats(25_000), start + Duration::from_secs(300)));
    }

    // A hostile sequence can sum past u64 even when each spend is within an
    // operator's cap. Without the checked add the total wraps and reads small.
    #[test]
    fn a_total_that_overflows_is_refused() {
        let now = Instant::now();
        let w = KeySpendWindow::new(Duration::from_secs(60), Amount::from_sat(u64::MAX));
        assert!(w.check_and_record_at(tx(1), sats(u64::MAX), now));
        assert!(!w.check_and_record_at(tx(2), sats(u64::MAX), now));
    }

    #[test]
    fn a_zero_total_refuses_everything() {
        let now = Instant::now();
        let w = KeySpendWindow::new(Duration::from_secs(60), Amount::ZERO);
        assert!(!w.check_and_record_at(tx(1), sats(1), now));
        // Even a zero-value spend, which would otherwise be free: a configured
        // zero means this node is not spending.
        assert!(!w.check_and_record_at(tx(2), Amount::ZERO, now));
    }

    fn write_saved(path: &Path, value: serde_json::Value) {
        std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    // The reset this file exists to stop: a restart must resume the total, the
    // transactions already charged.
    #[test]
    fn a_saved_window_resumes_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let w = KeySpendWindow::open(&path, 100_000, false).unwrap();
        assert!(w.check_and_record(tx(1), sats(60_000)));
        assert!(w.check_and_record(tx(2), sats(10_000)));
        drop(w);

        let w = KeySpendWindow::open(&path, 100_000, false).unwrap();
        assert_eq!(w.recorded(), sats(70_000));
        assert!(!w.check_and_record(tx(3), sats(30_001)));
        // Another input of a transaction charged before the restart is still
        // not charged twice.
        assert!(w.check_and_record(tx(1), sats(60_000)));
        assert!(w.check_and_record(tx(3), sats(30_000)));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    // A node that may have taken over from another has no way to know what the
    // other approved, so it counts the window as spent rather than empty, and
    // holds a full window from each start until a charge has been saved.
    #[test]
    fn a_missing_file_starts_empty_unless_the_node_may_have_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = KeySpendWindow::open(&dir.path().join("fresh.json"), 100_000, false).unwrap();
        assert_eq!(fresh.recorded(), Amount::ZERO);
        assert!(fresh.check_and_record(tx(1), sats(100_000)));

        let path = dir.path().join("promoted.json");
        let promoted = KeySpendWindow::open(&path, 100_000, true).unwrap();
        assert!(!promoted.check_and_record(tx(1), sats(1)));
        assert!(!path.exists(), "a failed start leaves nothing behind");
        drop(promoted);

        let restarted = KeySpendWindow::open(&path, 100_000, true).unwrap();
        assert_eq!(restarted.recorded(), sats(100_000));
        let later = Instant::now() + KEY_SPEND_WINDOW + Duration::from_secs(1);
        assert!(restarted.check_and_record_at(tx(1), sats(100_000), later));
    }

    // Saved times are wall clock, the only time that survives a restart. One
    // older than the window is gone, and one after the clock, as when the
    // clock was set back, is held a full window from now rather than less.
    #[test]
    fn saved_times_are_read_against_the_clock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let now = unix_now();
        write_saved(
            &path,
            serde_json::json!({
                "version": 1,
                                "spends": [
                    {"at": now - 2 * 86_400, "txid": tx(1).to_string(), "sats": 50_000},
                    {"at": now + 3_600, "txid": tx(2).to_string(), "sats": 20_000},
                    {"at": now - 3_600, "txid": tx(3).to_string(), "sats": 10_000},
                ],
            }),
        );
        let w = KeySpendWindow::open(&path, 100_000, false).unwrap();
        assert_eq!(w.recorded(), sats(30_000));

        // Half an hour before a day from now the hour-old spend has aged out
        // and the future-dated one has not. Within an hour of boot the
        // monotonic clock cannot reach back that far, as on Windows, where it
        // counts from boot, so the hour-old spend is held from now instead.
        let t = Instant::now() + KEY_SPEND_WINDOW - Duration::from_secs(1_800);
        let held = if Instant::now()
            .checked_sub(Duration::from_secs(3_600))
            .is_some()
        {
            20_000
        } else {
            30_000
        };
        assert!(!w.check_and_record_at(tx(9), sats(100_001 - held), t));
        assert!(w.check_and_record_at(tx(9), sats(100_000 - held), t));
    }

    // Reading a damaged file as empty would hand out a fresh day's total, so
    // anything that is not a window this version wrote is refused.
    #[test]
    fn a_file_that_is_not_a_window_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let spend = |sats: u64| serde_json::json!({"at": unix_now(), "txid": tx(1).to_string(), "sats": sats});
        let refused = |bytes: Vec<u8>| {
            std::fs::write(&path, bytes).unwrap();
            KeySpendWindow::open(&path, 100_000, false).unwrap_err()
        };
        let json = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
        refused(b"not json".to_vec());
        refused(json(serde_json::json!({"version": 2, "spends": []})));
        refused(json(
            serde_json::json!({"version": 1, "spends": [], "extra": 1}),
        ));
        refused(json(
            serde_json::json!({"version": 1,             "spends": [{"at": 1, "txid": "zz", "sats": 1}]}),
        ));
        refused(json(
            serde_json::json!({"version": 1,             "spends": [spend(u64::MAX), spend(1)]}),
        ));
        refused(json(serde_json::json!({"version": 1, "spends": [],
            "unknown": null})));
        let many: Vec<_> = (0..=MAX_TRACKED_SPENDS).map(|_| spend(1)).collect();
        refused(json(serde_json::json!({"version": 1, "spends": many})));
        let err = refused(vec![b' '; MAX_STATE_FILE_BYTES as usize + 1]);
        assert!(err.contains("larger"), "{err}");
    }

    // An approval the file does not hold would be forgotten on the next
    // restart, so a charge that cannot be saved is refused, and the window
    // stays as it was.
    #[test]
    fn a_charge_that_cannot_be_saved_is_refused_and_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let w = KeySpendWindow::open(&path, 100_000, false).unwrap();
        assert!(w.check_and_record(tx(1), sats(10_000)));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(!w.check_and_record(tx(2), sats(10_000)));
        assert_eq!(w.recorded(), sats(10_000));
    }

    // A merged entry holds the newest time of what it replaced, so nothing it
    // holds ages out sooner than it would have alone, and it survives a save
    // and reload.
    #[test]
    fn a_merged_window_holds_its_newest_time_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let w = KeySpendWindow::open(&path, u64::MAX / 2, false).unwrap();
        let start = Instant::now();
        let late = start + Duration::from_secs(3_600);
        for i in 0..MAX_TRACKED_SPENDS as u32 {
            let at = if i == 1 { late } else { start };
            assert!(w.check_and_record_at(tx(i + 1), sats(1), at));
        }
        assert!(w.check_and_record_at(tx(u32::MAX), sats(1), late));
        let merged = w.state.lock().spends[0];
        assert_eq!(merged.at, late);
        assert_eq!(merged.amount, sats(MAX_TRACKED_SPENDS as u64 / 2));
        drop(w);
        let w = KeySpendWindow::open(&path, u64::MAX / 2, false).unwrap();
        assert_eq!(w.recorded(), sats(MAX_TRACKED_SPENDS as u64 + 1));
    }

    // A re-request for a transaction claiming less than it was charged
    // changes nothing, so it is not written again. One claiming the same
    // amount is another input of it, whose signature is usable, so it moves
    // the hold to now and must be saved.
    #[test]
    fn a_charge_that_changes_nothing_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let w = KeySpendWindow::open(&path, 100_000, false).unwrap();
        assert!(w.check_and_record(tx(1), sats(10_000)));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(w.check_and_record(tx(2), Amount::ZERO), "moves nothing out");
        assert!(
            w.check_and_record(tx(1), sats(9_000)),
            "nothing new to save"
        );

        assert!(
            !w.check_and_record(tx(1), sats(10_000)),
            "an equal re-request moves the hold, so it must be saved"
        );
        assert!(
            !w.check_and_record(tx(1), sats(10_001)),
            "an increase must be saved"
        );
    }

    // The time a spend is saved at is read from the wall clock when it is
    // charged, so a clock corrected after startup is not carried into it.
    #[test]
    fn a_spend_is_saved_at_the_wall_clock_time_it_was_charged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        let w = KeySpendWindow::open(&path, 100_000, false).unwrap();
        let before = unix_now();
        assert!(w.check_and_record(tx(1), sats(1)));
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let at = saved["spends"][0]["at"].as_u64().unwrap();
        assert!((before..=unix_now()).contains(&at), "{at}");
    }
}
