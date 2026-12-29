// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Unified NIP-55 signing-decision orchestrator.
//!
//! The auto-sign decision was a policy engine implemented in Kotlin
//! (`Nip55ContentProvider` for the background/auto path and `Nip55Activity` for
//! the foreground path), which duplicated the gate ordering, precedence and
//! DENY-wins rules across two files -- a divergence risk in security-critical
//! signing. This module hoists that decision into Rust so both paths share one
//! source of truth. It composes the existing policy primitives
//! (`nip55_relay_auth_gate`, `evaluate_sign_policy_selection`, `nip55_resolve_decision`,
//! `assess_signing_risk`) in the exact gate order:
//!
//!   caller-verified -> kill-switch -> lock -> front-door rate limit ->
//!   velocity -> relay-auth whitelist -> app expiry, permission lookup and
//!   standing DENY -> sign policy -> standing permission. An expired app, an
//!   unreadable permission store or an explicit per-app DENY rejects before the
//!   sign policy can approve, and an explicit per-app ASK keeps the sign policy
//!   from auto-approving. Under `Manual` a standing ALLOW is asked as well,
//!   except for the public key. The relay-auth whitelist only ever refuses: it
//!   rejects a relay that is not on it and approves nothing.
//!
//! The function is pure: the Android layer gathers the platform inputs (verified
//! caller, lock flag, the stateful front-door and opt-in rate-limit
//! results, velocity window counts, stored permission rows, and the current
//! clock readings) and this function makes the decision. Availability failures
//! (no signing handler, no permission store) are caller-side plumbing errors and
//! are handled by the caller before it invokes this function. The kill switch is
//! the one input read from the core: `Nip55Handler::evaluate_request` reads it
//! and passes it in, so the platform cannot report it released.

use crate::nip55::{
    nip55_extract_relay_host, nip55_relay_auth_gate, signable_event_kind_from_json,
    Nip55RelayAuthGate, Nip55RequestType,
};
use crate::nip55_policy::{resolve_decision, Nip55PermissionDecision, Nip55StoredPermission};
use crate::signing_policy::{
    assess_signing_risk, evaluate_sign_policy_selection, AutoSignDecision, SignPolicyEvaluation,
    SignPolicySelection, SigningAuthLevel, SigningRequestContext, SigningRiskAssessment,
};

const KIND_NIP42_AUTH: u32 = 22242;

/// Result of the caller's velocity check. The caller runs the check-and-record
/// atomically (querying the window counts and recording the request in one
/// transaction, so concurrent requests cannot race past the limit) and passes
/// the outcome here. `TimedOut` and `Blocked` both fail closed.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum Nip55VelocityCheck {
    Allowed,
    Blocked,
    TimedOut,
}

// When a caller is not opted in to auto-signing, the sign-policy gate is fed a
// synthetic "allowed" rate-check so `evaluate_sign_policy_selection` runs; the
// not-opted-in denial itself happens inside it via its `!is_opted_in` check.
// These limits are cosmetic (only the variant and `recent_count` reach the
// decision) and mirror the Android `VelocityConfig` defaults.
const NON_OPT_IN_HOURLY_LIMIT: u32 = 1000;
const NON_OPT_IN_DAILY_LIMIT: u32 = 5000;

/// Platform inputs for a single NIP-55 signing decision. The Android layer
/// gathers each field (running the stateful limiters, querying the velocity log
/// and permission store, reading the clocks) and this record carries the results
/// into the pure decision.
#[derive(uniffi::Record, Clone, Debug)]
pub struct Nip55DecisionInputs {
    /// The Android-verified calling package. Empty or `caller_verified == false`
    /// is a hard "Request denied".
    pub package_name: String,
    /// Whether the caller passed Android package-signature verification.
    pub caller_verified: bool,
    /// Keep is locked (PIN store requires authentication).
    pub is_locked: bool,

    pub request_type: Nip55RequestType,
    /// The raw event JSON for a `SignEvent`. The signed event kind is derived
    /// from these bytes (never trusted from a separate field) so the auto-sign
    /// classification is bound to what is actually signed. Unused for
    /// non-`SignEvent` operations.
    pub event_json: String,

    /// Result of the coarse per-package front-door limiter (`false` fails closed).
    pub front_door_within_limit: bool,

    /// Outcome of the caller's atomic velocity check-and-record.
    pub velocity_check: Nip55VelocityCheck,

    /// Pre-normalized relay-auth whitelist (empty defers to normal resolution).
    pub relay_whitelist: Vec<String>,
    /// Whether reading the whitelist failed; `true` forces an auto-reject.
    pub relay_whitelist_read_failed: bool,

    /// The user's resolved 3-value sign-policy selection (per-app override ->
    /// global -> Manual default): Manual / Basic / Auto. `Basic` is a stricter
    /// auto-approval tier than `Auto`, auto-approving only requests the risk model
    /// rates as needing no extra authentication. `Manual` asks for every request
    /// but the public key, whatever permission is stored.
    pub policy_selection: SignPolicySelection,
    /// Whether the caller is opted in to auto-signing.
    pub is_opted_in: bool,
    /// The opt-in rate-limiter result. `None` (limiter unavailable, or its check
    /// timed out or errored) fails open to the UI. Ignored when not opted in.
    pub opt_in_rate_check: Option<AutoSignDecision>,
    /// Whether this app has signed this event kind before (audit-derived).
    pub has_signed_kind_before: bool,
    /// Age of the app's first grant, if known.
    pub app_age_ms: Option<u64>,
    /// The caller's current LOCAL hour (0-23) for risk scoring. It drives both
    /// the gate-7 auto-approve decision and the gate-8 risk shown in the prompt,
    /// so the score that gates the decision cannot diverge from the displayed one.
    pub current_hour: u32,

    /// Whether the app grant is expired: `None` (a lookup timeout) and
    /// `Some(true)` both reject; `Some(false)` continues.
    pub app_expired: Option<bool>,
    /// Whether the standing-permission lookup succeeded; `false` fails closed.
    pub permission_lookup_ok: bool,
    /// The kind-specific stored permission row (or the kind-agnostic row when the
    /// request carries no kind), already scoped to the correct relay by the caller.
    pub stored_exact_permission: Option<Nip55StoredPermission>,
    /// The kind-agnostic stored permission row.
    pub stored_generic_permission: Option<Nip55StoredPermission>,
    /// Monotonic and wall clock readings for permission-expiry evaluation.
    pub now_elapsed_ms: i64,
    pub now_wall_ms: i64,
    /// The kind a NIP-44 v3 request's stored row is scoped to. It only caps a
    /// standing allow for a sensitive kind; it never opens the generic-row
    /// fallback. `None`, or a kind beyond `i32`, leaves a standing allow with
    /// no effect (the request prompts). Ignored for every other request type.
    pub v3_kind: Option<u32>,
}

/// The decision for a NIP-55 request.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum Nip55Outcome {
    /// Auto-approve. Still subject to the caller's execution-time checks
    /// (pre-approval and, for `GetPublicKey`, pubkey verification).
    AutoApprove,
    /// Reject the request (NIP-55 `rejected = true`). `reason` is the audit action
    /// label, matching the Android audit log. `retire_caller` asks the app to
    /// also retire the caller's grants, opt-in and tier, which it does only for
    /// an expired app. The flag, not the reason text, is what the app should act
    /// on, since the reason is an audit label free to change.
    Reject { reason: String, retire_caller: bool },
    /// A hard error (a distinct error cursor, not a rejection).
    Error { message: String },
    /// No auto-decision: prompt the user. Carries the risk assessment and the
    /// authentication level the UI must enforce.
    RequireUi {
        required_auth: SigningAuthLevel,
        risk: SigningRiskAssessment,
    },
}

fn auth_rank(level: &SigningAuthLevel) -> u8 {
    match level {
        SigningAuthLevel::None => 0,
        SigningAuthLevel::Pin => 1,
        SigningAuthLevel::Biometric => 2,
        SigningAuthLevel::Explicit => 3,
    }
}

/// Whether the foreground approval must present a biometric prompt: every
/// non-`GetPublicKey` request does, and a `GetPublicKey` does only when the risk
/// requires at least PIN-level auth. Mirrors the Android `needsBiometric`
/// computation so the foreground path shares this rule.
#[uniffi::export]
pub fn nip55_needs_biometric(
    request_type: Nip55RequestType,
    required_auth: SigningAuthLevel,
) -> bool {
    request_type != Nip55RequestType::GetPublicKey
        || auth_rank(&required_auth) >= auth_rank(&SigningAuthLevel::Pin)
}

fn recent_count_of(rate_check: &AutoSignDecision) -> u32 {
    match rate_check {
        AutoSignDecision::Allowed { recent_count, .. } => *recent_count,
        _ => 0,
    }
}

/// Evaluate a NIP-55 signing request against the full policy gate sequence and
/// return the decision. See the module docs for the gate order. The kill
/// switch is read by the caller from the core, never taken from the platform.
pub(crate) fn evaluate_nip55_request(
    inputs: Nip55DecisionInputs,
    signing_killed: bool,
) -> Nip55Outcome {
    // Gate 0: caller must be a verified, non-blank package.
    if !inputs.caller_verified || inputs.package_name.trim().is_empty() {
        return Nip55Outcome::Error {
            message: "Request denied".to_string(),
        };
    }

    // Gate 1: kill switch.
    if signing_killed {
        return Nip55Outcome::Error {
            message: crate::nip55::KILL_SWITCH_MESSAGE.to_string(),
        };
    }

    // Gate 2: lock.
    if inputs.is_locked {
        return Nip55Outcome::Error {
            message: "Keep is locked, please unlock it first".to_string(),
        };
    }

    // Gate 3: coarse front-door rate limit.
    if !inputs.front_door_within_limit {
        return Nip55Outcome::Error {
            message: "Too many requests, please try again later".to_string(),
        };
    }

    // Gate 4: request-count velocity. The caller's atomic check-and-record has
    // already decided; a timeout or a block both fail closed.
    match inputs.velocity_check {
        Nip55VelocityCheck::TimedOut => {
            return Nip55Outcome::Reject {
                reason: "deny_velocity_timeout".to_string(),
                retire_caller: false,
            }
        }
        Nip55VelocityCheck::Blocked => {
            return Nip55Outcome::Reject {
                reason: "velocity_blocked".to_string(),
                retire_caller: false,
            }
        }
        Nip55VelocityCheck::Allowed => {}
    }

    // Derive the event kind from the bytes that will actually be signed, using
    // the same parse as the signer. A SignEvent whose kind cannot be determined
    // cannot be classified for sensitivity, so it fails closed rather than
    // risking an auto-approve of a mislabeled sensitive event.
    let event_kind: Option<u32> = if inputs.request_type == Nip55RequestType::SignEvent {
        match signable_event_kind_from_json(&inputs.event_json) {
            Some(kind) => Some(u32::from(kind)),
            None => {
                return Nip55Outcome::Reject {
                    reason: "invalid_event_kind".to_string(),
                    retire_caller: false,
                }
            }
        }
    } else {
        None
    };

    // The NIP-42 relay-auth gate is only meaningful for a kind-22242 SignEvent,
    // and only gate 5 reads it.
    let is_relay_auth =
        inputs.request_type == Nip55RequestType::SignEvent && event_kind == Some(KIND_NIP42_AUTH);
    let relay_host = if is_relay_auth {
        nip55_extract_relay_host(inputs.event_json.clone())
    } else {
        None
    };
    let relay_gate: Option<Nip55RelayAuthGate> = if is_relay_auth {
        Some(if inputs.relay_whitelist_read_failed {
            Nip55RelayAuthGate::AutoReject
        } else {
            nip55_relay_auth_gate(relay_host.clone(), inputs.relay_whitelist.clone())
        })
    } else {
        None
    };

    // Gate 5: enforce the relay-auth whitelist AUTO_REJECT before the sign policy,
    // so a non-whitelisted relay can never be auto-approved by an Auto sign policy.
    //
    // Exhaustive rather than an equality test: this is the gate's only reader,
    // so a variant added later would otherwise fall through a security gate in
    // silence. Here it is a compile error until someone decides what it means.
    match relay_gate {
        Some(Nip55RelayAuthGate::AutoReject) => {
            return Nip55Outcome::Reject {
                reason: "deny_relay_whitelist".to_string(),
                retire_caller: false,
            };
        }
        Some(Nip55RelayAuthGate::Whitelisted | Nip55RelayAuthGate::Defer) | None => {}
    }

    // Gate 6: app expiry, the permission lookup and a standing DENY, before the
    // sign policy, so neither an expired app nor one the user explicitly denied
    // is ever auto-approved. Each fails closed: an unknown expiry or an unreadable
    // permission store rejects, since either could hide a denial.
    match inputs.app_expired {
        None => {
            return Nip55Outcome::Reject {
                reason: "deny_timeout".to_string(),
                retire_caller: false,
            }
        }
        Some(true) => {
            return Nip55Outcome::Reject {
                reason: "deny_expired".to_string(),
                retire_caller: true,
            }
        }
        Some(false) => {}
    }
    if !inputs.permission_lookup_ok {
        return Nip55Outcome::Reject {
            reason: "lookup_timeout".to_string(),
            retire_caller: false,
        };
    }
    // `event_kind` is bounded to u16 at derivation, so the i32 cast never wraps.
    let resolve_kind = event_kind.map(|k| k as i32);
    let is_v3 = matches!(
        inputs.request_type,
        Nip55RequestType::Nip44V3Encrypt | Nip55RequestType::Nip44V3Decrypt
    );
    let v3_cap_kind = inputs.v3_kind.and_then(|k| i32::try_from(k).ok());
    let cap_kind = if is_v3 { v3_cap_kind } else { resolve_kind };
    let decision = resolve_decision(
        inputs.stored_exact_permission.as_ref(),
        inputs.stored_generic_permission.as_ref(),
        resolve_kind,
        cap_kind,
        inputs.now_elapsed_ms,
        inputs.now_wall_ms,
    );
    // A v3 row is kind-scoped, so without a usable kind the allow cannot be
    // capped and stands for nothing: prompt instead. Deny and Ask still apply.
    let decision =
        if is_v3 && v3_cap_kind.is_none() && decision == Some(Nip55PermissionDecision::Allow) {
            None
        } else {
            decision
        };
    if decision == Some(Nip55PermissionDecision::Deny) {
        return Nip55Outcome::Reject {
            reason: "deny".to_string(),
            retire_caller: false,
        };
    }

    let ctx = SigningRequestContext {
        operation: inputs.request_type.clone(),
        package_name: inputs.package_name.clone(),
        event_kind,
        has_signed_kind_before: inputs.has_signed_kind_before,
        app_age_ms: inputs.app_age_ms,
    };

    // Gate 7: sign policy. When opted in, use the limiter result (an unavailable
    // limiter fails open to the UI, i.e. falls through to gate 8). When not opted
    // in, feed a synthetic "allowed" so evaluate_sign_policy_selection runs and
    // applies its own not-opted-in denial.
    //
    // This path takes the user's 3-value `SignPolicySelection`, so each tier gets
    // its own behavior: `Manual` never auto-approves, `Basic` auto-approves only
    // below the stricter `BASIC_RISK_THRESHOLD`, and `Auto` auto-approves only
    // below `RISK_ESCALATION_THRESHOLD`. `Basic` is therefore a strict subset of
    // `Auto`. Both tiers score against `inputs.current_hour`, the same local hour
    // gate 8 displays.
    let (policy_result, recent_count) = if inputs.is_opted_in {
        match &inputs.opt_in_rate_check {
            None => (SignPolicyEvaluation::FallToUi, 0),
            Some(rate_check) => (
                evaluate_sign_policy_selection(
                    inputs.policy_selection,
                    ctx.clone(),
                    true,
                    rate_check.clone(),
                    inputs.current_hour,
                ),
                recent_count_of(rate_check),
            ),
        }
    } else {
        let fabricated = AutoSignDecision::Allowed {
            hourly_count: 0,
            daily_count: 0,
            recent_count: 0,
            hourly_limit: NON_OPT_IN_HOURLY_LIMIT,
            daily_limit: NON_OPT_IN_DAILY_LIMIT,
        };
        (
            evaluate_sign_policy_selection(
                inputs.policy_selection,
                ctx.clone(),
                false,
                fabricated,
                inputs.current_hour,
            ),
            0,
        )
    };

    // An ASK row is only ever set by the user, to be asked, and the sign policy
    // does not override that choice.
    //
    // `None` passes here, unlike at gate 8, and deliberately: a sign-policy
    // auto-approval is the user opting a tier into signing low-risk requests
    // without a prompt, which is not a per-app grant. It is bounded instead by
    // the tier, the risk score and `is_sensitive_kind`, which sends every
    // sensitive kind to the UI. Relay auth is one, so this cannot approve the
    // relay auth that gate 8 refuses without a standing permission. It can
    // still approve a non-sensitive kind with no standing permission, which is
    // the tier doing what the user opted it into.
    if policy_result == SignPolicyEvaluation::AutoApprove
        && decision != Some(Nip55PermissionDecision::Ask)
    {
        return Nip55Outcome::AutoApprove;
    }

    // Gate 8: standing permission, and the only thing that authorizes a
    // signature here.
    //
    // A whitelisted relay used to auto-approve on its own, excluding only an
    // explicit DENY or ASK. `None` was not excluded, and `None` is an app that
    // holds no standing permission at all, so membership of the relay
    // whitelist authorized signing for an app that had never been granted
    // anything. Nothing earlier stopped it: gate 6 passes an unknown app
    // because absent settings read as not expired, and gate 7 resolves such an
    // app to MANUAL, which does not auto-approve and so fell through to here
    // rather than stopping it. Background only, since the foreground activity
    // prompts, which is the case with no user present to notice.
    //
    // The whitelist is a constraint on which relays may be signed for, not a
    // grant. AUTO_REJECT at gate 5 is what it is for: a non-whitelisted relay
    // is refused. Membership removes that refusal and nothing more, so a
    // request still needs a requester-scoped permission or a prompt.
    //
    // A relay auth whose relay cannot be read has no relay to scope a grant
    // to, so every such event would share one. It is always asked.
    //
    // `Manual` promises the approval screen whatever was saved, so an ALLOW is
    // asked too. The public key is the exception: it signs and reveals nothing
    // else, and clients read it in the background to find the account.
    let manual_asks = inputs.policy_selection == SignPolicySelection::Manual
        && inputs.request_type != Nip55RequestType::GetPublicKey;
    match decision {
        Some(Nip55PermissionDecision::Allow)
            if manual_asks || (is_relay_auth && relay_host.is_none()) =>
        {
            let risk = assess_signing_risk(ctx, recent_count, inputs.current_hour);
            Nip55Outcome::RequireUi {
                required_auth: risk.required_auth.clone(),
                risk,
            }
        }
        Some(Nip55PermissionDecision::Allow) => Nip55Outcome::AutoApprove,
        Some(Nip55PermissionDecision::Deny) => Nip55Outcome::Reject {
            reason: "deny".to_string(),
            retire_caller: false,
        },
        Some(Nip55PermissionDecision::Ask) | None => {
            let risk = assess_signing_risk(ctx, recent_count, inputs.current_hour);
            Nip55Outcome::RequireUi {
                required_auth: risk.required_auth.clone(),
                risk,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    // Baseline: a benign non-sensitive SignEvent that clears gates 0-7 (Basic
    // policy, not opted in -> FallToUi) and reaches gate 8 with no standing
    // decision, i.e. RequireUi. Individual tests mutate one field to exercise one
    // gate.
    fn base() -> Nip55DecisionInputs {
        Nip55DecisionInputs {
            package_name: "com.example.client".to_string(),
            caller_verified: true,
            is_locked: false,
            request_type: Nip55RequestType::SignEvent,
            event_json: r#"{"kind":1}"#.to_string(),
            front_door_within_limit: true,
            velocity_check: Nip55VelocityCheck::Allowed,
            relay_whitelist: vec![],
            relay_whitelist_read_failed: false,
            policy_selection: SignPolicySelection::Basic,
            is_opted_in: false,
            opt_in_rate_check: None,
            has_signed_kind_before: true,
            app_age_ms: Some(2 * DAY_MS),
            current_hour: 12,
            app_expired: Some(false),
            permission_lookup_ok: true,
            stored_exact_permission: None,
            stored_generic_permission: None,
            now_elapsed_ms: 10_000_000,
            now_wall_ms: 1_700_000_000_000,
            v3_kind: None,
        }
    }

    fn allowed() -> AutoSignDecision {
        AutoSignDecision::Allowed {
            hourly_count: 1,
            daily_count: 1,
            recent_count: 0,
            hourly_limit: 100,
            daily_limit: 500,
        }
    }

    fn perm(decision: &str) -> Nip55StoredPermission {
        Nip55StoredPermission {
            decision: decision.to_string(),
            expires_at: None,
            created_at: 1_700_000_000_000,
            created_at_elapsed: 0,
            duration_ms: None,
        }
    }

    fn reject_reason(outcome: &Nip55Outcome) -> &str {
        match outcome {
            Nip55Outcome::Reject {
                reason,
                retire_caller,
            } => {
                assert_eq!(*retire_caller, reason == "deny_expired", "{reason}");
                reason
            }
            other => panic!("expected Reject, got {other:?}"),
        }
    }

    fn error_message(outcome: &Nip55Outcome) -> &str {
        match outcome {
            Nip55Outcome::Error { message } => message,
            other => panic!("expected Error, got {other:?}"),
        }
    }

    fn is_require_ui(outcome: &Nip55Outcome) -> bool {
        matches!(outcome, Nip55Outcome::RequireUi { .. })
    }

    // Gate 0: caller verification.
    #[test]
    fn unverified_caller_is_denied() {
        let mut i = base();
        i.caller_verified = false;
        assert_eq!(
            error_message(&evaluate_nip55_request(i, false)),
            "Request denied"
        );
    }

    #[test]
    fn blank_package_is_denied() {
        let mut i = base();
        i.package_name = "   ".to_string();
        assert_eq!(
            error_message(&evaluate_nip55_request(i, false)),
            "Request denied"
        );
    }

    // Gate 1: kill switch.
    #[test]
    fn kill_switch_errors() {
        let i = base();
        assert_eq!(
            error_message(&evaluate_nip55_request(i, true)),
            "Signing is disabled (kill switch is active)"
        );
    }

    // The handler reads the switch from the core: released lets the request
    // through to the later gates, and engaged or unreadable refuses both the
    // decision and the request itself.
    #[test]
    fn the_handler_reads_the_kill_switch_from_the_core() {
        use crate::baseline_presign_policy_tests::KillSwitchOffStorage;
        use crate::storage::SecureStorage;
        use std::sync::Arc;
        let storage = Arc::new(KillSwitchOffStorage::with_switch_off());
        let mobile = Arc::new(crate::KeepMobile::new(storage.clone()).unwrap());
        let handler = crate::nip55::Nip55Handler::new(Arc::clone(&mobile));
        let request = || crate::nip55::Nip55Request {
            request_type: Nip55RequestType::GetPublicKey,
            content: String::new(),
            pubkey: None,
            return_type: "signature".into(),
            compression_type: "none".into(),
            callback_url: None,
            id: None,
            current_user: None,
            permissions: None,
            kind: None,
            scope: None,
        };
        let refused = |result: Result<_, crate::KeepMobileError>| {
            matches!(result, Err(crate::KeepMobileError::PolicyViolation { reason })
                if reason == crate::nip55::KILL_SWITCH_MESSAGE)
        };
        assert!(is_require_ui(&handler.evaluate_request(base())));
        assert!(
            matches!(
                handler.handle_request(request(), "c".into()),
                Err(crate::KeepMobileError::NotInitialized)
            ),
            "released, the request reaches its handler"
        );

        mobile
            .kill_switch_unsaved
            .store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(
            error_message(&handler.evaluate_request(base())),
            crate::nip55::KILL_SWITCH_MESSAGE,
            "an engagement that has not saved refuses"
        );
        assert!(refused(handler.handle_request(request(), "c".into())));
        mobile
            .kill_switch_unsaved
            .store(false, std::sync::atomic::Ordering::Release);

        mobile.set_kill_switch(true).unwrap();
        assert_eq!(
            error_message(&handler.evaluate_request(base())),
            crate::nip55::KILL_SWITCH_MESSAGE
        );
        assert!(refused(handler.handle_request(request(), "c".into())));
        for response in handler.handle_batch_request(vec![request(), request()], "c".into()) {
            assert!(response.result.is_empty() && response.event.is_none());
            assert_eq!(response.error.as_deref(), Some("request failed"));
        }

        storage
            .store_share_by_key(
                crate::KILL_SWITCH_STORAGE_KEY.into(),
                b"not json".to_vec(),
                crate::persistence::storage_metadata("kill_switch"),
            )
            .unwrap();
        assert_eq!(
            error_message(&handler.evaluate_request(base())),
            crate::nip55::KILL_SWITCH_MESSAGE,
            "an unreadable switch refuses"
        );
        assert!(refused(handler.handle_request(request(), "c".into())));
    }

    // A switch engaged while a request is served withholds what it produced.
    #[test]
    fn a_switch_engaged_mid_request_withholds_the_result() {
        use crate::baseline_presign_policy_tests::KillSwitchOffStorage;
        use std::sync::atomic::Ordering;
        use std::sync::Arc;
        let storage = Arc::new(KillSwitchOffStorage::holding(crate::ShareMetadataInfo {
            name: "share".into(),
            identifier: 1,
            threshold: 2,
            total_shares: 3,
            group_pubkey: vec![7u8; 32],
            did_backup: true,
        }));
        let mobile = Arc::new(crate::KeepMobile::new(storage.clone()).unwrap());
        let handler = crate::nip55::Nip55Handler::new(mobile);
        let request = || crate::nip55::Nip55Request {
            request_type: Nip55RequestType::GetPublicKey,
            content: String::new(),
            pubkey: None,
            return_type: "signature".into(),
            compression_type: "none".into(),
            callback_url: None,
            id: None,
            current_user: None,
            permissions: None,
            kind: None,
            scope: None,
        };
        let response = handler.handle_request(request(), "c".into()).unwrap();
        assert_eq!(response.result, hex::encode([7u8; 32]));

        storage
            .engage_on_metadata_read
            .store(true, Ordering::SeqCst);
        let withheld = handler.handle_request(request(), "c".into());
        assert!(
            matches!(&withheld, Err(crate::KeepMobileError::PolicyViolation { reason })
                if reason == crate::nip55::KILL_SWITCH_MESSAGE),
            "{withheld:?}"
        );
    }

    // Gate 2: lock.
    #[test]
    fn lock_errors() {
        let mut i = base();
        i.is_locked = true;
        assert_eq!(
            error_message(&evaluate_nip55_request(i, false)),
            "Keep is locked, please unlock it first"
        );
    }

    // Gate 3: front-door rate limit.
    #[test]
    fn front_door_rate_limit_errors() {
        let mut i = base();
        i.front_door_within_limit = false;
        assert_eq!(
            error_message(&evaluate_nip55_request(i, false)),
            "Too many requests, please try again later"
        );
    }

    // Gate precedence: earlier gates win over later ones.
    #[test]
    fn caller_verification_precedes_kill_switch() {
        let mut i = base();
        i.caller_verified = false;
        assert_eq!(
            error_message(&evaluate_nip55_request(i, true)),
            "Request denied"
        );
    }

    #[test]
    fn kill_switch_precedes_front_door() {
        let mut i = base();
        i.front_door_within_limit = false;
        assert_eq!(
            error_message(&evaluate_nip55_request(i, true)),
            "Signing is disabled (kill switch is active)"
        );
    }

    // Gate 4: velocity.
    #[test]
    fn velocity_query_timeout_rejects() {
        let mut i = base();
        i.velocity_check = Nip55VelocityCheck::TimedOut;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_velocity_timeout"
        );
    }

    #[test]
    fn velocity_blocked_rejects() {
        let mut i = base();
        i.velocity_check = Nip55VelocityCheck::Blocked;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "velocity_blocked"
        );
    }

    #[test]
    fn front_door_precedes_velocity() {
        let mut i = base();
        i.front_door_within_limit = false;
        i.velocity_check = Nip55VelocityCheck::TimedOut;
        assert_eq!(
            error_message(&evaluate_nip55_request(i, false)),
            "Too many requests, please try again later"
        );
    }

    // Gate 5: relay-auth whitelist pre-gate (kind 22242 only).
    fn relay_auth_event(host: &str) -> String {
        format!(r#"{{"kind":22242,"tags":[["relay","wss://{host}"]]}}"#)
    }

    #[test]
    fn relay_not_whitelisted_rejects_before_policy() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.notallowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(allowed());
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_relay_whitelist"
        );
    }

    #[test]
    fn relay_whitelist_read_failure_rejects_for_auth_kind() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.relay_whitelist_read_failed = true;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_relay_whitelist"
        );
    }

    #[test]
    fn relay_gate_ignored_for_non_auth_kind() {
        // A non-22242 kind never consults the relay gate, even with a read
        // failure and a non-empty whitelist (base event_json is kind 1).
        let mut i = base();
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.relay_whitelist_read_failed = true;
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    // A remembered grant answers a relay auth only when its relay can be read.
    // Every unreadable relay would otherwise share one grant.
    #[test]
    fn a_relay_auth_without_a_readable_relay_is_always_asked() {
        let decide = |relay: &str, stored: &str| {
            let mut i = base();
            i.event_json = format!(r#"{{"kind":22242,"tags":[["relay","{relay}"]]}}"#);
            i.stored_exact_permission = Some(perm(stored));
            evaluate_nip55_request(i, false)
        };
        assert_eq!(
            decide("wss://relay.example.com", "allow"),
            Nip55Outcome::AutoApprove
        );
        for unreadable in ["https://relay.example.com", "wss:/relay.example.com", ""] {
            assert!(
                is_require_ui(&decide(unreadable, "allow")),
                "{unreadable:?}"
            );
            assert_eq!(reject_reason(&decide(unreadable, "deny")), "deny");
        }
    }

    // The relay-auth gate and the sensitive-kind gate key off the kind derived
    // from event_json, not a caller claim: a duplicate `kind` key resolves (serde
    // last-wins, matching the signer) to 22242 and is gated as relay-auth.
    #[test]
    fn derived_kind_drives_relay_auth_not_a_caller_claim() {
        let mut i = base();
        i.event_json = r#"{"kind":1,"tags":[["relay","wss://relay.notallowed.com"]],"kind":22242}"#
            .to_string();
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(allowed());
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_relay_whitelist"
        );
    }

    // A SignEvent whose kind cannot be derived from the bytes fails closed.
    #[test]
    fn sign_event_missing_kind_rejects() {
        let mut i = base();
        i.event_json = r#"{"tags":[]}"#.to_string();
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "invalid_event_kind"
        );
    }

    #[test]
    fn sign_event_out_of_range_kind_rejects() {
        let mut i = base();
        i.event_json = r#"{"kind":70000}"#.to_string(); // > u16::MAX
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "invalid_event_kind"
        );
    }

    #[test]
    fn sign_event_malformed_json_rejects() {
        let mut i = base();
        i.event_json = "not json".to_string();
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "invalid_event_kind"
        );
    }

    // Even opted-in under an Auto policy, a sensitive kind in the bytes escalates
    // to the UI rather than auto-approving.
    #[test]
    fn sensitive_kind_in_bytes_blocks_auto_approve() {
        let mut i = base();
        i.event_json = r#"{"kind":4}"#.to_string();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(allowed());
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    // Gate 7: sign policy.
    #[test]
    fn opted_in_auto_policy_benign_auto_approves() {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(allowed());
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    #[test]
    fn not_opted_in_auto_policy_never_auto_approves() {
        let mut i = base();
        i.is_opted_in = false;
        i.policy_selection = SignPolicySelection::Auto;
        // Falls through to gate 8; no stored grant -> RequireUi (not AutoApprove).
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn opted_in_sensitive_kind_falls_to_ui() {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.event_json = r#"{"kind":4}"#.to_string(); // sensitive (NIP-04 DM)
        i.opt_in_rate_check = Some(allowed());
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn opted_in_limiter_unavailable_falls_to_ui() {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = None;
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn opted_in_rate_limited_falls_to_ui() {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(AutoSignDecision::HourlyLimitExceeded);
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn opted_in_limiter_unavailable_still_honors_stored_allow() {
        // Limiter unavailable falls to gate 8, which auto-approves only on a
        // standing ALLOW grant.
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = None;
        i.stored_exact_permission = Some(perm("allow"));
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    // Gate 7: the Basic tier is a strictly stricter auto-approval band than Auto.
    // A benign SignEvent from an app of unknown age (+5) inside a high-frequency
    // burst (+20) scores exactly 25 at the fixture's normal local hour (12),
    // between BASIC_RISK_THRESHOLD (20) and RISK_ESCALATION_THRESHOLD (40).
    fn mid_band_risk_base() -> Nip55DecisionInputs {
        let mut i = base();
        i.is_opted_in = true;
        i.app_age_ms = None;
        i.opt_in_rate_check = Some(AutoSignDecision::Allowed {
            hourly_count: 12,
            daily_count: 12,
            recent_count: 11,
            hourly_limit: 100,
            daily_limit: 500,
        });
        i
    }

    #[test]
    fn mid_band_risk_auto_approves_under_auto() {
        let mut i = mid_band_risk_base();
        i.policy_selection = SignPolicySelection::Auto;
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    #[test]
    fn mid_band_risk_falls_to_ui_under_basic() {
        let mut i = mid_band_risk_base();
        i.policy_selection = SignPolicySelection::Basic;
        match evaluate_nip55_request(i, false) {
            Nip55Outcome::RequireUi { risk, .. } => {
                assert_eq!(
                    risk.score, 25,
                    "expected the deterministic mid-band score between the Basic and Auto thresholds"
                );
            }
            other => panic!("expected RequireUi, got {other:?}"),
        }
    }

    #[test]
    fn manual_policy_never_auto_approves() {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Manual;
        i.opt_in_rate_check = Some(allowed());
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    const EVERY_OPERATION_BUT_THE_PUBLIC_KEY: [Nip55RequestType; 8] = [
        Nip55RequestType::SignEvent,
        Nip55RequestType::Nip04Encrypt,
        Nip55RequestType::Nip04Decrypt,
        Nip55RequestType::Nip44Encrypt,
        Nip55RequestType::Nip44Decrypt,
        Nip55RequestType::Nip44V3Encrypt,
        Nip55RequestType::Nip44V3Decrypt,
        Nip55RequestType::DecryptZapEvent,
    ];

    // Each request auto-approves on the same ALLOW under Basic, so what asks
    // under Manual is the policy and nothing else about the request.
    #[test]
    fn manual_policy_asks_despite_a_stored_allow() {
        for request_type in EVERY_OPERATION_BUT_THE_PUBLIC_KEY {
            for opted_in in [false, true] {
                let mut i = base();
                i.request_type = request_type.clone();
                i.v3_kind = Some(1);
                i.is_opted_in = opted_in;
                i.opt_in_rate_check = opted_in.then(allowed);
                i.stored_exact_permission = Some(perm("allow"));
                assert_eq!(
                    evaluate_nip55_request(i.clone(), false),
                    Nip55Outcome::AutoApprove,
                    "{request_type:?} {opted_in}"
                );
                i.policy_selection = SignPolicySelection::Manual;
                assert!(
                    is_require_ui(&evaluate_nip55_request(i, false)),
                    "{request_type:?} {opted_in}"
                );
            }
        }
    }

    #[test]
    fn manual_policy_asks_despite_a_generic_allow() {
        let mut i = base();
        i.stored_generic_permission = Some(perm("allow"));
        assert_eq!(
            evaluate_nip55_request(i.clone(), false),
            Nip55Outcome::AutoApprove
        );
        i.policy_selection = SignPolicySelection::Manual;
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn manual_policy_asks_for_a_whitelisted_relay_with_an_allow() {
        let mut i = base();
        i.policy_selection = SignPolicySelection::Manual;
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.stored_exact_permission = Some(perm("allow"));
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn manual_policy_still_rejects_a_stored_deny() {
        for request_type in EVERY_OPERATION_BUT_THE_PUBLIC_KEY
            .into_iter()
            .chain([Nip55RequestType::GetPublicKey])
        {
            let mut i = base();
            i.policy_selection = SignPolicySelection::Manual;
            i.request_type = request_type;
            i.v3_kind = Some(1);
            i.stored_exact_permission = Some(perm("deny"));
            assert_eq!(reject_reason(&evaluate_nip55_request(i, false)), "deny");
        }
    }

    // The refusals before the sign policy stay refusals, not prompts.
    #[test]
    fn manual_policy_keeps_the_earlier_refusals() {
        let mut manual = base();
        manual.policy_selection = SignPolicySelection::Manual;
        manual.stored_exact_permission = Some(perm("allow"));
        assert!(matches!(
            evaluate_nip55_request(manual.clone(), true),
            Nip55Outcome::Error { .. }
        ));

        let mut expired = manual.clone();
        expired.app_expired = Some(true);
        let mut unknown_expiry = manual.clone();
        unknown_expiry.app_expired = None;
        let mut unreadable = manual.clone();
        unreadable.permission_lookup_ok = false;
        let mut off_whitelist = manual;
        off_whitelist.event_json = relay_auth_event("relay.other.com");
        off_whitelist.relay_whitelist = vec!["relay.allowed.com".to_string()];
        for (inputs, reason) in [
            (expired, "deny_expired"),
            (unknown_expiry, "deny_timeout"),
            (unreadable, "lookup_timeout"),
            (off_whitelist, "deny_relay_whitelist"),
        ] {
            assert_eq!(
                reject_reason(&evaluate_nip55_request(inputs, false)),
                reason
            );
        }
    }

    #[test]
    fn manual_policy_keeps_a_stored_allow_for_the_public_key() {
        let mut i = base();
        i.policy_selection = SignPolicySelection::Manual;
        i.request_type = Nip55RequestType::GetPublicKey;
        assert!(is_require_ui(&evaluate_nip55_request(i.clone(), false)));
        i.stored_exact_permission = Some(perm("allow"));
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    // Gate 7 must score against `inputs.current_hour` (the caller's LOCAL hour),
    // not any clock of its own. A new app (+15) sits just under BASIC_RISK_THRESHOLD
    // (20) at a normal hour, so the extra UnusualTime (+10) at an unusual hour is
    // what tips it to the UI. Pinning both ends here means substituting a fixed
    // hour, or reintroducing a wall-clock read, fails this test rather than
    // silently widening the Basic band at night.
    fn new_app_basic_base() -> Nip55DecisionInputs {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Basic;
        i.app_age_ms = Some(DAY_MS / 2);
        i.opt_in_rate_check = Some(allowed());
        i
    }

    #[test]
    fn basic_auto_approves_a_new_app_at_a_normal_local_hour() {
        let mut i = new_app_basic_base();
        i.current_hour = 12;
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    #[test]
    fn basic_falls_to_ui_for_the_same_request_at_an_unusual_local_hour() {
        let mut i = new_app_basic_base();
        i.current_hour = 3;
        match evaluate_nip55_request(i, false) {
            Nip55Outcome::RequireUi { risk, .. } => {
                assert_eq!(
                    risk.score, 25,
                    "the unusual local hour must add UnusualTime on top of NewApp"
                );
            }
            other => panic!("expected RequireUi at an unusual local hour, got {other:?}"),
        }
    }

    #[test]
    fn low_risk_auto_approves_under_both_basic_and_auto() {
        for selection in [SignPolicySelection::Basic, SignPolicySelection::Auto] {
            let mut i = base();
            i.is_opted_in = true;
            i.policy_selection = selection;
            i.opt_in_rate_check = Some(allowed());
            assert_eq!(
                evaluate_nip55_request(i, false),
                Nip55Outcome::AutoApprove,
                "{selection:?} should auto-approve a low-risk request"
            );
        }
    }

    // Gate 6: expiry, lookup and standing DENY; gate 8: standing decision.
    #[test]
    fn app_expiry_timeout_rejects() {
        let mut i = base();
        i.app_expired = None;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_timeout"
        );
    }

    #[test]
    fn app_expired_rejects() {
        let mut i = base();
        i.app_expired = Some(true);
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_expired"
        );
    }

    // An expired app, or one whose expiry could not be looked up, is rejected
    // even when its sign policy would auto-approve the request.
    #[test]
    fn expiry_rejects_before_an_auto_approving_policy() {
        for selection in [SignPolicySelection::Auto, SignPolicySelection::Basic] {
            for (expired, reason) in [(Some(true), "deny_expired"), (None, "deny_timeout")] {
                let mut i = base();
                i.is_opted_in = true;
                i.policy_selection = selection;
                i.opt_in_rate_check = Some(allowed());
                assert_eq!(
                    evaluate_nip55_request(i.clone(), false),
                    Nip55Outcome::AutoApprove
                );
                i.app_expired = expired;
                assert_eq!(
                    reject_reason(&evaluate_nip55_request(i, false)),
                    reason,
                    "{selection:?} with app_expired {expired:?}"
                );
            }
        }
    }

    // An explicit per-app DENY, or a permission store that could not be read
    // (it could hide one), rejects even when the sign policy would auto-approve.
    #[test]
    fn standing_deny_rejects_before_an_auto_approving_policy() {
        for selection in [SignPolicySelection::Auto, SignPolicySelection::Basic] {
            let mut i = base();
            i.is_opted_in = true;
            i.policy_selection = selection;
            i.opt_in_rate_check = Some(allowed());
            assert_eq!(
                evaluate_nip55_request(i.clone(), false),
                Nip55Outcome::AutoApprove
            );
            let mut denied = i.clone();
            denied.stored_exact_permission = Some(perm("deny"));
            assert_eq!(
                reject_reason(&evaluate_nip55_request(denied, false)),
                "deny",
                "{selection:?}"
            );
            let mut unreadable = i;
            unreadable.permission_lookup_ok = false;
            assert_eq!(
                reject_reason(&evaluate_nip55_request(unreadable, false)),
                "lookup_timeout",
                "{selection:?}"
            );
        }
    }

    // Of the stored decisions, a live DENY (exact or kind-agnostic, by either
    // clock) rejects and an explicit ASK prompts, even under an auto-approving
    // policy; a lapsed DENY row no longer applies.
    #[test]
    fn stored_decisions_against_an_auto_approving_policy() {
        let mut i = base();
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(allowed());
        let mut generic = i.clone();
        generic.stored_generic_permission = Some(perm("deny"));
        assert_eq!(
            reject_reason(&evaluate_nip55_request(generic, false)),
            "deny"
        );
        for (exact, generic) in [(Some(perm("ask")), None), (None, Some(perm("ask")))] {
            let mut ask = i.clone();
            ask.stored_exact_permission = exact;
            ask.stored_generic_permission = generic;
            assert!(matches!(
                evaluate_nip55_request(ask, false),
                Nip55Outcome::RequireUi { .. }
            ));
        }
        let monotonic = |duration_ms| Nip55StoredPermission {
            created_at_elapsed: 1_000,
            duration_ms: Some(duration_ms),
            ..perm("deny")
        };
        let mut live = i.clone();
        live.stored_exact_permission = Some(monotonic(DAY_MS as i64));
        assert_eq!(reject_reason(&evaluate_nip55_request(live, false)), "deny");
        let mut lapsed = i.clone();
        lapsed.stored_exact_permission = Some(monotonic(1_000));
        assert_eq!(
            evaluate_nip55_request(lapsed, false),
            Nip55Outcome::AutoApprove
        );
        let mut lapsed_wall = i;
        lapsed_wall.stored_exact_permission = Some(Nip55StoredPermission {
            expires_at: Some(1),
            ..perm("deny")
        });
        assert_eq!(
            evaluate_nip55_request(lapsed_wall, false),
            Nip55Outcome::AutoApprove
        );
    }

    #[test]
    fn permission_lookup_timeout_rejects() {
        let mut i = base();
        i.permission_lookup_ok = false;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "lookup_timeout"
        );
    }

    #[test]
    fn stored_allow_auto_approves() {
        let mut i = base();
        i.stored_exact_permission = Some(perm("allow"));
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    #[test]
    fn stored_deny_rejects() {
        let mut i = base();
        i.stored_exact_permission = Some(perm("deny"));
        assert_eq!(reject_reason(&evaluate_nip55_request(i, false)), "deny");
    }

    #[test]
    fn stored_ask_requires_ui() {
        let mut i = base();
        i.stored_exact_permission = Some(perm("ask"));
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn no_stored_decision_requires_ui() {
        assert!(is_require_ui(&evaluate_nip55_request(base(), false)));
    }

    // Gate 8: the relay whitelist constrains which relays may be signed for; it
    // does not grant permission to sign.
    #[test]
    fn whitelist_membership_alone_does_not_authorize_signing() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        // Same inputs as `no_stored_decision_requires_ui` plus the whitelist,
        // so this pins that adding the whitelist changes nothing about
        // authorization.
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    /// The granted path still works: a whitelisted relay and a standing ALLOW
    /// for the kind auto-approves, which is what the whitelist is combined with
    /// rather than a substitute for.
    #[test]
    fn a_whitelisted_relay_with_a_standing_allow_auto_approves() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.stored_exact_permission = Some(perm("allow"));
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    /// A relay outside a configured whitelist is still refused, so the
    /// constraint the whitelist exists for is untouched.
    #[test]
    fn a_relay_outside_the_whitelist_is_still_refused() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.other.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.stored_exact_permission = Some(perm("allow"));
        // The reason, not just the variant: any rejection would also satisfy a
        // variant match, including a malformed event, and what this pins is that
        // gate 5 refuses even over a standing ALLOW.
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_relay_whitelist"
        );
    }

    #[test]
    fn whitelisted_relay_deny_still_wins() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.stored_exact_permission = Some(perm("deny"));
        assert_eq!(reject_reason(&evaluate_nip55_request(i, false)), "deny");
    }

    #[test]
    fn whitelisted_relay_defers_to_an_explicit_ask() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.stored_exact_permission = Some(perm("ask"));
        assert!(matches!(
            evaluate_nip55_request(i, false),
            Nip55Outcome::RequireUi { .. }
        ));
    }

    // Relay auth is a sensitive kind, so a kind-agnostic DENY does not resolve
    // for it. That leaves no standing decision, which is a prompt rather than a
    // signature: the blanket row does not reject, and nothing grants either.
    #[test]
    fn a_kind_agnostic_deny_leaves_relay_auth_without_a_decision() {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i.stored_generic_permission = Some(perm("deny"));
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    // A whitelisted relay must not bypass the gate-6 fail-closed checks (expiry
    // and lookup), which reject before any standing permission is considered.
    fn whitelisted_relay_base() -> Nip55DecisionInputs {
        let mut i = base();
        i.event_json = relay_auth_event("relay.allowed.com");
        i.relay_whitelist = vec!["relay.allowed.com".to_string()];
        i
    }

    #[test]
    fn whitelisted_relay_app_expiry_timeout_still_rejects() {
        let mut i = whitelisted_relay_base();
        i.app_expired = None;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_timeout"
        );
    }

    #[test]
    fn whitelisted_relay_expired_app_still_rejects() {
        let mut i = whitelisted_relay_base();
        i.app_expired = Some(true);
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "deny_expired"
        );
    }

    #[test]
    fn whitelisted_relay_lookup_timeout_still_rejects() {
        let mut i = whitelisted_relay_base();
        i.permission_lookup_ok = false;
        assert_eq!(
            reject_reason(&evaluate_nip55_request(i, false)),
            "lookup_timeout"
        );
    }

    // Non-SignEvent operations: gate 7 always falls to UI; gates 6 and 8 resolve.
    #[test]
    fn get_public_key_stored_allow_auto_approves() {
        let mut i = base();
        i.request_type = Nip55RequestType::GetPublicKey;
        i.stored_exact_permission = Some(perm("allow"));
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    #[test]
    fn encrypt_op_requires_ui_with_sensitive_operation_risk() {
        let mut i = base();
        i.request_type = Nip55RequestType::Nip44Encrypt;
        i.is_opted_in = true;
        i.policy_selection = SignPolicySelection::Auto;
        i.opt_in_rate_check = Some(allowed());
        match evaluate_nip55_request(i, false) {
            Nip55Outcome::RequireUi { risk, .. } => {
                assert!(risk
                    .factors
                    .contains(&crate::signing_policy::SigningRiskFactor::SensitiveOperation));
            }
            other => panic!("expected RequireUi, got {other:?}"),
        }
    }

    // RequireUi carries the risk-derived auth level.
    #[test]
    fn require_ui_sensitive_kind_escalates_auth() {
        let mut i = base();
        i.event_json = r#"{"kind":4}"#.to_string(); // sensitive -> risk >= 40 -> Biometric
        match evaluate_nip55_request(i, false) {
            Nip55Outcome::RequireUi {
                required_auth,
                risk,
            } => {
                assert!(risk.score >= 40);
                assert_eq!(required_auth, SigningAuthLevel::Biometric);
            }
            other => panic!("expected RequireUi, got {other:?}"),
        }
    }

    // needs_biometric helper.
    #[test]
    fn needs_biometric_rules() {
        assert!(!nip55_needs_biometric(
            Nip55RequestType::GetPublicKey,
            SigningAuthLevel::None
        ));
        assert!(nip55_needs_biometric(
            Nip55RequestType::GetPublicKey,
            SigningAuthLevel::Pin
        ));
        assert!(nip55_needs_biometric(
            Nip55RequestType::GetPublicKey,
            SigningAuthLevel::Explicit
        ));
        assert!(nip55_needs_biometric(
            Nip55RequestType::SignEvent,
            SigningAuthLevel::None
        ));
    }

    fn aged_allow(age_ms: i64) -> Nip55StoredPermission {
        Nip55StoredPermission {
            created_at: base().now_wall_ms - age_ms,
            ..perm("allow")
        }
    }

    #[test]
    fn a_sensitive_sign_event_allow_past_the_cap_requires_ui() {
        for (age_ms, auto) in [(DAY_MS as i64 - 1, true), (DAY_MS as i64, false)] {
            let mut i = base();
            i.event_json = r#"{"kind":4}"#.to_string();
            i.stored_exact_permission = Some(aged_allow(age_ms));
            let outcome = evaluate_nip55_request(i, false);
            assert_eq!(outcome == Nip55Outcome::AutoApprove, auto, "{age_ms}");
            assert!(auto || is_require_ui(&outcome), "{outcome:?}");
        }
    }

    #[test]
    fn a_v3_allow_for_a_sensitive_kind_past_the_cap_requires_ui() {
        for request_type in [
            Nip55RequestType::Nip44V3Encrypt,
            Nip55RequestType::Nip44V3Decrypt,
        ] {
            for (age_ms, auto) in [(DAY_MS as i64 - 1, true), (DAY_MS as i64, false)] {
                let mut i = base();
                i.request_type = request_type.clone();
                i.v3_kind = Some(4);
                i.stored_exact_permission = Some(aged_allow(age_ms));
                let outcome = evaluate_nip55_request(i, false);
                assert_eq!(
                    outcome == Nip55Outcome::AutoApprove,
                    auto,
                    "{request_type:?} {age_ms}"
                );
                assert!(auto || is_require_ui(&outcome), "{outcome:?}");
            }
        }
    }

    #[test]
    fn a_v3_kind_never_opens_the_generic_fallback() {
        let mut i = base();
        i.request_type = Nip55RequestType::Nip44V3Encrypt;
        i.v3_kind = Some(1);
        i.stored_generic_permission = Some(perm("allow"));
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    fn v3_without_kind(stored: &str) -> Nip55Outcome {
        let mut i = base();
        i.request_type = Nip55RequestType::Nip44V3Decrypt;
        i.stored_exact_permission = Some(perm(stored));
        evaluate_nip55_request(i, false)
    }

    #[test]
    fn a_v3_allow_without_its_kind_requires_ui() {
        assert!(is_require_ui(&v3_without_kind("allow")));
    }

    #[test]
    fn a_v3_deny_without_its_kind_still_rejects() {
        assert_eq!(reject_reason(&v3_without_kind("deny")), "deny");
    }

    #[test]
    fn a_v3_kind_beyond_i32_is_treated_as_missing() {
        let mut i = base();
        i.request_type = Nip55RequestType::Nip44V3Encrypt;
        i.v3_kind = Some(u32::MAX);
        i.stored_exact_permission = Some(perm("allow"));
        assert!(is_require_ui(&evaluate_nip55_request(i, false)));
    }

    #[test]
    fn v3_kind_is_ignored_for_a_sign_event() {
        let mut i = base();
        i.v3_kind = Some(4);
        i.stored_exact_permission = Some(aged_allow(10 * DAY_MS as i64));
        assert_eq!(evaluate_nip55_request(i, false), Nip55Outcome::AutoApprove);
    }

    #[test]
    fn a_sensitive_allow_past_the_monotonic_cap_requires_ui() {
        for (elapsed_age, auto) in [(DAY_MS as i64 - 1, true), (DAY_MS as i64, false)] {
            let mut i = base();
            i.event_json = r#"{"kind":4}"#.to_string();
            i.now_elapsed_ms = 2 * DAY_MS as i64;
            i.stored_exact_permission = Some(Nip55StoredPermission {
                created_at_elapsed: i.now_elapsed_ms - elapsed_age,
                ..aged_allow(0)
            });
            let outcome = evaluate_nip55_request(i, false);
            assert_eq!(outcome == Nip55Outcome::AutoApprove, auto, "{elapsed_age}");
            assert!(auto || is_require_ui(&outcome), "{outcome:?}");
        }
    }
}
