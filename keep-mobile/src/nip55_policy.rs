// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! NIP-55 permission policy: the standing-authorization decision, the
//! grant-duration clamp, and the expiry rules for app-scoped signing
//! permissions. This is the single source of truth for the policy; the Android
//! layer owns only the Room storage and supplies the current wall and monotonic
//! clock readings (a platform capability), mirroring how `RiskAssessor` gathers
//! data for the Rust `assess_signing_risk` scorer.

use crate::signing_policy::is_sensitive_kind;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;

/// How long a granted NIP-55 permission persists. Mirrors keep-android's
/// `nip55/PermissionEntities.kt::PermissionDuration`. `JustThisTime` is the
/// one-shot default (never persisted); `Forever` never expires.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nip55PermissionDuration {
    JustThisTime,
    OneMinute,
    FiveMinutes,
    TenMinutes,
    OneHour,
    OneDay,
    Forever,
}

impl Nip55PermissionDuration {
    fn millis(self) -> Option<i64> {
        match self {
            Self::JustThisTime | Self::Forever => None,
            Self::OneMinute => Some(MINUTE_MS),
            Self::FiveMinutes => Some(5 * MINUTE_MS),
            Self::TenMinutes => Some(10 * MINUTE_MS),
            Self::OneHour => Some(HOUR_MS),
            Self::OneDay => Some(DAY_MS),
        }
    }
}

/// A standing per-(app, request-type, kind) decision. `Ask` and an absent row
/// both mean "prompt the user".
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nip55PermissionDecision {
    Allow,
    Deny,
    Ask,
}

/// A persisted permission row as the Android storage layer holds it. Times are
/// epoch / uptime milliseconds (`i64`, matching Kotlin `Long`);
/// `created_at_elapsed` is `SystemClock.elapsedRealtime()` (0 on legacy rows
/// written before monotonic tracking).
#[derive(uniffi::Record, Clone, Debug)]
pub struct Nip55StoredPermission {
    pub decision: String,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub created_at_elapsed: i64,
    pub duration_ms: Option<i64>,
}

/// Parse a stored decision string. Unknown values fail closed to `Deny`,
/// mirroring `PermissionDecision.fromString`.
fn parse_decision(value: &str) -> Nip55PermissionDecision {
    match value.to_ascii_lowercase().as_str() {
        "allow" => Nip55PermissionDecision::Allow,
        "ask" => Nip55PermissionDecision::Ask,
        _ => Nip55PermissionDecision::Deny,
    }
}

/// Whole-millisecond lifetime of a duration; `None` for the one-shot and
/// forever variants.
#[uniffi::export]
pub fn nip55_duration_millis(duration: Nip55PermissionDuration) -> Option<i64> {
    duration.millis()
}

/// Whether a grant of this duration is written to storage (everything except
/// the one-shot `JustThisTime`).
#[uniffi::export]
pub fn nip55_duration_should_persist(duration: Nip55PermissionDuration) -> bool {
    duration != Nip55PermissionDuration::JustThisTime
}

/// Clamp an about-to-be-granted duration: a `Forever` grant for a sensitive
/// event kind is downgraded to one day, so a single approval can never
/// permanently auto-approve a sensitive operation. Mirrors
/// `PermissionStore.grantPermission`.
#[uniffi::export]
pub fn nip55_effective_grant_duration(
    event_kind: Option<i32>,
    duration: Nip55PermissionDuration,
) -> Nip55PermissionDuration {
    if let Some(kind) = event_kind {
        if kind >= 0
            && is_sensitive_kind(kind as u32)
            && duration == Nip55PermissionDuration::Forever
        {
            return Nip55PermissionDuration::OneDay;
        }
    }
    duration
}

/// True when a `(created_at, duration)` lifetime has expired. Prefers the
/// monotonic (`created_at_elapsed` + `duration_ms`) clock and falls back to
/// wall-clock when the monotonic stamp is absent; a backwards wall-clock jump
/// relative to `created_at` reads as expired (fail-closed against clock
/// manipulation). This is the timestamp rule only, shared by permission rows
/// and per-app settings. A stored permission row's full expiry, including the
/// sensitive-kind cap, is `nip55_permission_expired`. Mirrors
/// `PermissionEntities.kt::isTimestampExpired`.
#[uniffi::export]
pub fn nip55_timestamp_expired(
    expires_at: Option<i64>,
    created_at: i64,
    created_at_elapsed: i64,
    duration_ms: Option<i64>,
    now_elapsed_ms: i64,
    now_wall_ms: i64,
) -> bool {
    if expires_at.is_none() && duration_ms.is_none() {
        return false;
    }
    if let Some(duration_ms) = duration_ms {
        if created_at_elapsed > 0 {
            if now_elapsed_ms < created_at_elapsed {
                return true;
            }
            if now_elapsed_ms - created_at_elapsed >= duration_ms {
                return true;
            }
        } else {
            let wall_expiry = created_at.saturating_add(duration_ms);
            if now_wall_ms < created_at || now_wall_ms >= wall_expiry {
                return true;
            }
        }
    }
    if let Some(expires_at) = expires_at {
        let clock_manipulated = now_wall_ms < created_at;
        if clock_manipulated || expires_at <= now_wall_ms {
            return true;
        }
    }
    false
}

fn is_expired(perm: &Nip55StoredPermission, now_elapsed_ms: i64, now_wall_ms: i64) -> bool {
    nip55_timestamp_expired(
        perm.expires_at,
        perm.created_at,
        perm.created_at_elapsed,
        perm.duration_ms,
        now_elapsed_ms,
        now_wall_ms,
    )
}

/// An allow for a sensitive kind never outlives the clamped `Forever` grant,
/// measured from its original creation, whatever its stored lifetime says (rows
/// written before the clamp, before the kind became sensitive, or with a longer
/// bound). The wall clock is always checked, and the monotonic clock too when
/// the row carries a monotonic stamp, so rolling either clock back cannot extend
/// the grant. A missing (non-positive) or future `created_at`, or a monotonic
/// reading below the stamp, reads as expired.
fn sensitive_allow_past_ceiling(
    perm: &Nip55StoredPermission,
    cap_kind: Option<i32>,
    now_elapsed_ms: i64,
    now_wall_ms: i64,
) -> bool {
    let Some(kind) = cap_kind else {
        return false;
    };
    if kind < 0
        || !is_sensitive_kind(kind as u32)
        || parse_decision(&perm.decision) != Nip55PermissionDecision::Allow
    {
        return false;
    }
    let Some(lifetime_ms) =
        nip55_effective_grant_duration(cap_kind, Nip55PermissionDuration::Forever).millis()
    else {
        return true;
    };
    if perm.created_at <= 0
        || now_wall_ms < perm.created_at
        || now_wall_ms >= perm.created_at.saturating_add(lifetime_ms)
    {
        return true;
    }
    perm.created_at_elapsed > 0
        && (now_elapsed_ms < perm.created_at_elapsed
            || now_elapsed_ms.saturating_sub(perm.created_at_elapsed) >= lifetime_ms)
}

/// True when a stored permission row no longer applies to a request for
/// `event_kind` (the signed event kind, or the NIP-44 v3 kind the row is scoped
/// to): its own lifetime has expired, or it is an allow for a sensitive kind
/// past the clamped `Forever` lifetime. The single expiry rule shared by the
/// decision and by the permissions screen and cleanup.
#[uniffi::export]
pub fn nip55_permission_expired(
    permission: Nip55StoredPermission,
    event_kind: Option<i32>,
    now_elapsed_ms: i64,
    now_wall_ms: i64,
) -> bool {
    permission_expired(&permission, event_kind, now_elapsed_ms, now_wall_ms)
}

fn permission_expired(
    perm: &Nip55StoredPermission,
    cap_kind: Option<i32>,
    now_elapsed_ms: i64,
    now_wall_ms: i64,
) -> bool {
    is_expired(perm, now_elapsed_ms, now_wall_ms)
        || sensitive_allow_past_ceiling(perm, cap_kind, now_elapsed_ms, now_wall_ms)
}

/// Resolve the standing decision for a request. `exact` is the row keyed by the
/// specific event kind (or the kind-agnostic row when the request carries no
/// kind); `generic` is the kind-agnostic row. A non-sensitive kind falls back
/// to the generic grant; a sensitive kind never does (it must be granted
/// per-kind). `None` means "no standing decision -- prompt the user". An `Allow`
/// is not final: the `Manual` sign policy still prompts, except for
/// `GetPublicKey`. Mirrors
/// `PermissionStore.getPermissionDecision`.
#[uniffi::export]
pub fn nip55_resolve_decision(
    exact: Option<Nip55StoredPermission>,
    generic: Option<Nip55StoredPermission>,
    event_kind: Option<i32>,
    now_elapsed_ms: i64,
    now_wall_ms: i64,
) -> Option<Nip55PermissionDecision> {
    resolve_decision(
        exact.as_ref(),
        generic.as_ref(),
        event_kind,
        event_kind,
        now_elapsed_ms,
        now_wall_ms,
    )
}

/// `nip55_resolve_decision` with the kind that caps the exact row passed apart
/// from `event_kind`, so a NIP-44 v3 request caps its kind-scoped row without
/// opening the generic-row fallback, which only a signed event kind may use.
pub(crate) fn resolve_decision(
    exact: Option<&Nip55StoredPermission>,
    generic: Option<&Nip55StoredPermission>,
    event_kind: Option<i32>,
    cap_kind: Option<i32>,
    now_elapsed_ms: i64,
    now_wall_ms: i64,
) -> Option<Nip55PermissionDecision> {
    if let Some(p) = exact {
        if !permission_expired(p, cap_kind, now_elapsed_ms, now_wall_ms) {
            return Some(parse_decision(&p.decision));
        }
    }
    if let Some(kind) = event_kind {
        if kind >= 0 && !is_sensitive_kind(kind as u32) {
            if let Some(g) = generic {
                if !permission_expired(g, event_kind, now_elapsed_ms, now_wall_ms) {
                    return Some(parse_decision(&g.decision));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // From signing_policy::SENSITIVE_KINDS: kind 4 (DM) is sensitive, kind 1
    // (text note) is not.
    const SENSITIVE_KIND: i32 = 4;
    const PLAIN_KIND: i32 = 1;

    fn perm(
        decision: &str,
        created_at: i64,
        created_at_elapsed: i64,
        duration_ms: Option<i64>,
    ) -> Nip55StoredPermission {
        Nip55StoredPermission {
            decision: decision.to_string(),
            expires_at: None,
            created_at,
            created_at_elapsed,
            duration_ms,
        }
    }

    #[test]
    fn no_expiry_fields_never_expires() {
        let p = perm("allow", 1_000, 0, None);
        assert!(!is_expired(&p, 10_000_000, 10_000_000));
    }

    #[test]
    fn monotonic_within_window_lives_past_window_expires() {
        // created at elapsed=1000, 1h duration.
        let p = perm("allow", 0, 1_000, Some(HOUR_MS));
        assert!(!is_expired(&p, 1_000 + HOUR_MS - 1, 0));
        assert!(is_expired(&p, 1_000 + HOUR_MS, 0));
    }

    #[test]
    fn monotonic_clock_rewind_reads_expired() {
        // Device rebooted: elapsedRealtime reset below created_at_elapsed.
        let p = perm("allow", 0, 5_000, Some(HOUR_MS));
        assert!(is_expired(&p, 10, 999_999_999));
    }

    #[test]
    fn wall_clock_fallback_when_no_monotonic_stamp() {
        let p = perm("allow", 1_000, 0, Some(HOUR_MS));
        assert!(!is_expired(&p, 0, 1_000 + HOUR_MS - 1));
        assert!(is_expired(&p, 0, 1_000 + HOUR_MS));
    }

    #[test]
    fn wall_clock_fallback_set_back_before_created_fails_closed() {
        let p = perm("allow", 5_000, 0, Some(HOUR_MS));
        assert!(!is_expired(&p, 0, 5_000));
        assert!(is_expired(&p, 0, 4_999));
    }

    #[test]
    fn legacy_expires_at_clock_manipulation_fails_closed() {
        let p = Nip55StoredPermission {
            decision: "allow".into(),
            expires_at: Some(10_000),
            created_at: 5_000,
            created_at_elapsed: 0,
            duration_ms: None,
        };
        // Wall clock set before created_at -> manipulated -> expired.
        assert!(is_expired(&p, 0, 4_000));
        // Normal: not yet reached.
        assert!(!is_expired(&p, 0, 9_000));
        // Past expiry.
        assert!(is_expired(&p, 0, 10_000));
    }

    #[test]
    fn sensitive_forever_clamps_to_one_day() {
        assert_eq!(
            nip55_effective_grant_duration(Some(SENSITIVE_KIND), Nip55PermissionDuration::Forever),
            Nip55PermissionDuration::OneDay
        );
        // Non-forever sensitive grants are untouched.
        assert_eq!(
            nip55_effective_grant_duration(Some(SENSITIVE_KIND), Nip55PermissionDuration::OneHour),
            Nip55PermissionDuration::OneHour
        );
        // Non-sensitive forever survives.
        assert_eq!(
            nip55_effective_grant_duration(Some(PLAIN_KIND), Nip55PermissionDuration::Forever),
            Nip55PermissionDuration::Forever
        );
        // No kind: forever survives.
        assert_eq!(
            nip55_effective_grant_duration(None, Nip55PermissionDuration::Forever),
            Nip55PermissionDuration::Forever
        );
    }

    #[test]
    fn exact_grant_is_returned() {
        let exact = Some(perm("allow", 0, 0, None));
        assert_eq!(
            nip55_resolve_decision(exact, None, Some(PLAIN_KIND), 0, 0),
            Some(Nip55PermissionDecision::Allow)
        );
    }

    #[test]
    fn non_sensitive_falls_back_to_generic() {
        // No exact row, generic allow, non-sensitive kind -> allow.
        let generic = Some(perm("allow", 0, 0, None));
        assert_eq!(
            nip55_resolve_decision(None, generic, Some(PLAIN_KIND), 0, 0),
            Some(Nip55PermissionDecision::Allow)
        );
    }

    #[test]
    fn sensitive_never_falls_back_to_generic() {
        let generic = Some(perm("allow", 0, 0, None));
        assert_eq!(
            nip55_resolve_decision(None, generic, Some(SENSITIVE_KIND), 0, 0),
            None
        );
    }

    #[test]
    fn expired_exact_does_not_decide() {
        // Exact row expired; no generic -> prompt.
        let exact = Some(perm("allow", 0, 1_000, Some(HOUR_MS)));
        assert_eq!(
            nip55_resolve_decision(exact, None, Some(PLAIN_KIND), 1_000 + HOUR_MS, 0),
            None
        );
    }

    #[test]
    fn deny_is_returned_and_unknown_fails_closed() {
        let deny = Some(perm("deny", 0, 0, None));
        assert_eq!(
            nip55_resolve_decision(deny, None, None, 0, 0),
            Some(Nip55PermissionDecision::Deny)
        );
        let garbage = Some(perm("not-a-decision", 0, 0, None));
        assert_eq!(
            nip55_resolve_decision(garbage, None, None, 0, 0),
            Some(Nip55PermissionDecision::Deny)
        );
    }

    #[test]
    fn nothing_stored_prompts() {
        assert_eq!(
            nip55_resolve_decision(None, None, Some(PLAIN_KIND), 0, 0),
            None
        );
    }

    #[test]
    fn raw_timestamp_export_matches_monotonic_window() {
        // 1h grant, monotonic stamp present.
        assert!(!nip55_timestamp_expired(
            None,
            0,
            1_000,
            Some(HOUR_MS),
            1_000 + HOUR_MS - 1,
            0
        ));
        assert!(nip55_timestamp_expired(
            None,
            0,
            1_000,
            Some(HOUR_MS),
            1_000 + HOUR_MS,
            0
        ));
        // No lifetime fields -> never expires.
        assert!(!nip55_timestamp_expired(
            None,
            0,
            0,
            None,
            i64::MAX,
            i64::MAX
        ));
    }

    const CREATED_MS: i64 = 1_700_000_000_000;
    const ADDRESSABLE_KIND: i32 = 30023;

    #[test]
    fn unbounded_sensitive_allow_past_lifetime_prompts() {
        for kind in [SENSITIVE_KIND, ADDRESSABLE_KIND] {
            let exact = Some(perm("allow", CREATED_MS, 0, None));
            assert_eq!(
                nip55_resolve_decision(exact, None, Some(kind), 0, CREATED_MS + DAY_MS),
                None
            );
        }
    }

    #[test]
    fn unbounded_sensitive_allow_within_lifetime_allows() {
        for kind in [SENSITIVE_KIND, ADDRESSABLE_KIND] {
            let exact = Some(perm("allow", CREATED_MS, 0, None));
            assert_eq!(
                nip55_resolve_decision(exact, None, Some(kind), 0, CREATED_MS + DAY_MS - 1),
                Some(Nip55PermissionDecision::Allow)
            );
        }
    }

    #[test]
    fn unbounded_plain_allow_never_expires() {
        let exact = Some(perm("allow", CREATED_MS, 0, None));
        assert_eq!(
            nip55_resolve_decision(exact, None, Some(PLAIN_KIND), 0, CREATED_MS + 365 * DAY_MS),
            Some(Nip55PermissionDecision::Allow)
        );
    }

    #[test]
    fn unbounded_sensitive_allow_missing_or_future_created_at_fails_closed() {
        for kind in [SENSITIVE_KIND, ADDRESSABLE_KIND] {
            for created_at in [0, -1, CREATED_MS + 1] {
                let exact = Some(perm("allow", created_at, 0, None));
                assert_eq!(
                    nip55_resolve_decision(exact, None, Some(kind), 0, CREATED_MS),
                    None
                );
            }
        }
    }

    #[test]
    fn sensitive_allow_bound_longer_than_ceiling_expires_at_ceiling() {
        let exact = Nip55StoredPermission {
            decision: "allow".into(),
            expires_at: Some(CREATED_MS + 2 * DAY_MS),
            created_at: CREATED_MS,
            created_at_elapsed: 1_000,
            duration_ms: Some(2 * DAY_MS),
        };
        assert_eq!(
            nip55_resolve_decision(
                Some(exact.clone()),
                None,
                Some(SENSITIVE_KIND),
                1_000 + DAY_MS - 1,
                CREATED_MS + DAY_MS - 1
            ),
            Some(Nip55PermissionDecision::Allow)
        );
        assert_eq!(
            nip55_resolve_decision(
                Some(exact),
                None,
                Some(SENSITIVE_KIND),
                1_000 + DAY_MS,
                CREATED_MS + DAY_MS
            ),
            None
        );
    }

    #[test]
    fn sensitive_allow_huge_duration_is_capped() {
        let exact = Some(perm("allow", CREATED_MS, 0, Some(i64::MAX)));
        assert_eq!(
            nip55_resolve_decision(exact, None, Some(ADDRESSABLE_KIND), 0, CREATED_MS + DAY_MS),
            None
        );
    }

    #[test]
    fn sensitive_allow_shorter_bound_expires_at_its_own_time() {
        let exact = perm("allow", CREATED_MS, 0, Some(HOUR_MS));
        assert_eq!(
            nip55_resolve_decision(
                Some(exact.clone()),
                None,
                Some(SENSITIVE_KIND),
                0,
                CREATED_MS + HOUR_MS - 1
            ),
            Some(Nip55PermissionDecision::Allow)
        );
        assert_eq!(
            nip55_resolve_decision(
                Some(exact),
                None,
                Some(SENSITIVE_KIND),
                0,
                CREATED_MS + HOUR_MS
            ),
            None
        );
    }

    #[test]
    fn sensitive_allow_wall_clock_rolled_back_still_capped_by_monotonic() {
        let exact = Some(perm("allow", CREATED_MS, 1_000, None));
        assert_eq!(
            nip55_resolve_decision(
                exact.clone(),
                None,
                Some(SENSITIVE_KIND),
                1_000 + DAY_MS - 1,
                CREATED_MS
            ),
            Some(Nip55PermissionDecision::Allow)
        );
        assert_eq!(
            nip55_resolve_decision(
                exact.clone(),
                None,
                Some(SENSITIVE_KIND),
                1_000 + DAY_MS,
                CREATED_MS
            ),
            None
        );
        assert_eq!(
            nip55_resolve_decision(exact, None, Some(SENSITIVE_KIND), 999, CREATED_MS),
            None
        );
    }

    #[test]
    fn permission_expired_export_includes_the_cap() {
        let row = perm("allow", CREATED_MS, 0, None);
        assert!(!nip55_timestamp_expired(
            None,
            CREATED_MS,
            0,
            None,
            0,
            CREATED_MS + DAY_MS
        ));
        assert!(nip55_permission_expired(
            row.clone(),
            Some(SENSITIVE_KIND),
            0,
            CREATED_MS + DAY_MS
        ));
        assert!(!nip55_permission_expired(
            row.clone(),
            Some(SENSITIVE_KIND),
            0,
            CREATED_MS + DAY_MS - 1
        ));
        assert!(!nip55_permission_expired(
            row,
            Some(PLAIN_KIND),
            0,
            CREATED_MS + DAY_MS
        ));
        assert!(!nip55_permission_expired(
            perm("deny", CREATED_MS, 0, None),
            Some(SENSITIVE_KIND),
            0,
            CREATED_MS + DAY_MS
        ));
        assert!(nip55_permission_expired(
            perm("deny", CREATED_MS, 0, Some(HOUR_MS)),
            Some(SENSITIVE_KIND),
            0,
            CREATED_MS + HOUR_MS
        ));
    }

    #[test]
    fn duration_millis_and_should_persist() {
        assert_eq!(
            nip55_duration_millis(Nip55PermissionDuration::JustThisTime),
            None
        );
        assert_eq!(
            nip55_duration_millis(Nip55PermissionDuration::Forever),
            None
        );
        assert_eq!(
            nip55_duration_millis(Nip55PermissionDuration::OneHour),
            Some(HOUR_MS)
        );
        assert_eq!(
            nip55_duration_millis(Nip55PermissionDuration::OneDay),
            Some(DAY_MS)
        );
        assert!(!nip55_duration_should_persist(
            Nip55PermissionDuration::JustThisTime
        ));
        assert!(nip55_duration_should_persist(
            Nip55PermissionDuration::Forever
        ));
        assert!(nip55_duration_should_persist(
            Nip55PermissionDuration::OneMinute
        ));
    }
}
