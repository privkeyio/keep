use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use keep_core::error::KeepError;
use keep_core::frost::ShareExport;
use keep_frost_net::{ProbeSkip, RelayPinStore, SpkiHash};
use tokio::sync::{broadcast, Semaphore};

use crate::state::{AppState, Event};

/// Map a keep-core error to an HTTP status: client errors (bad input, missing
/// share) vs. server-side failures (storage/IO/crypto).
fn err_status(e: &KeepError) -> StatusCode {
    match e {
        KeepError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        KeepError::KeyNotFound(_) | KeepError::NotFound(_) => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn hex8(bytes: &[u8]) -> String {
    bytes[..4.min(bytes.len())]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn parse_group(npub: &str) -> Result<[u8; 32], (StatusCode, &'static str)> {
    keep_core::keys::npub_to_bytes(npub)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid group npub"))
}

/// Health status for StartOS/Docker (report-only: a supervisor should not
/// restart on it). Unhealthy when a share is loaded but the co-signer failed
/// to start, so a boot-time fault is not shown as running.
pub async fn health(State(state): State<AppState>) -> (StatusCode, &'static str) {
    health_status(&state.bunker)
}

fn health_status(bunker: &crate::state::BunkerInfo) -> (StatusCode, &'static str) {
    if bunker.mode == "co-signer-failed" {
        (StatusCode::SERVICE_UNAVAILABLE, "co-signer-failed")
    } else {
        (StatusCode::OK, "ok")
    }
}

#[derive(Serialize)]
pub struct WsTicket {
    ticket: String,
}

/// Issues a single-use, short-lived ticket authorizing one WebSocket upgrade.
/// Gated by the bearer middleware; the ticket (not the durable token) is what
/// rides in the WS URL.
pub async fn ws_ticket(State(state): State<AppState>) -> impl IntoResponse {
    // Refuse rather than issue a ticket the health check has flagged: the ticket
    // authorizes a WebSocket upgrade, so a suspect value must never leave here.
    // This covers the health-check verdict only; a hard OS-entropy failure still
    // unwinds inside the RNG itself, which is tracked separately in keep-core.
    let Ok(bytes) = keep_core::crypto::try_random_bytes::<32>() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "entropy unavailable, try again",
        )
            .into_response();
    };
    let ticket: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    state.ws_tickets.issue(ticket.clone());
    Json(WsTicket { ticket }).into_response()
}

/// Returns the bunker connection details. The `url` carries the connection
/// `?secret=` which is sensitive; this endpoint is gated behind bearer auth.
pub async fn bunker(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.bunker.clone())
}

#[derive(Serialize)]
pub struct ShareDto {
    name: String,
    group: String,
    identifier: u16,
    threshold: u16,
    total_shares: u16,
    sign_count: u64,
    created_at: i64,
    last_used: Option<i64>,
    did_backup: bool,
    /// True for the group the co-signer is currently serving (the active share).
    active: bool,
}

pub async fn shares(State(state): State<AppState>) -> impl IntoResponse {
    let keep = state.keep.lock().await;
    let active_hex = keep.get_active_share_key();
    match keep.frost_list_shares() {
        Ok(shares) => {
            let dto: Vec<ShareDto> = shares
                .into_iter()
                .map(|s| ShareDto {
                    active: active_hex.as_deref() == Some(&hex::encode(s.metadata.group_pubkey)),
                    name: s.metadata.name.clone(),
                    group: keep_core::keys::bytes_to_npub(&s.metadata.group_pubkey),
                    identifier: s.metadata.identifier,
                    threshold: s.metadata.threshold,
                    total_shares: s.metadata.total_shares,
                    sign_count: s.metadata.sign_count,
                    created_at: s.metadata.created_at,
                    last_used: s.metadata.last_used,
                    did_backup: s.metadata.did_backup,
                })
                .collect();
            Json(dto).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "frost_list_shares failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "failed to list shares").into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct ShareRef {
    pub group: String,
    pub identifier: u16,
}

#[derive(Deserialize)]
pub struct ActiveGroupRequest {
    /// Group to co-sign for, as an npub.
    pub group: String,
}

#[derive(Serialize)]
pub struct ActiveGroupResponse {
    pub restarting: bool,
}

/// Switches which FROST group the co-signer serves (the persisted active share,
/// shared with keep-desktop/keep-android). The node rebinds by restarting: the
/// StartOS supervisor relaunches keep-web on exit, and `resolve_group` picks up
/// the new selection. Only groups this node holds a share for are accepted.
pub async fn set_active_group(
    State(state): State<AppState>,
    Json(body): Json<ActiveGroupRequest>,
) -> impl IntoResponse {
    let group = match parse_group(&body.group) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let hex_key = hex::encode(group);
    let keep = state.keep.lock().await;
    match keep.frost_list_shares() {
        Ok(shares) => {
            if !shares.iter().any(|s| s.metadata.group_pubkey == group) {
                return (StatusCode::NOT_FOUND, "no share for that group").into_response();
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "frost_list_shares failed");
            return (err_status(&e), "failed to list shares").into_response();
        }
    }
    // No-op when the requested group is already the active one: skip the
    // pointless persist + co-signer bounce (and the restart-loop DoS vector).
    if keep.get_active_share_key().as_deref() == Some(&hex_key) {
        return Json(ActiveGroupResponse { restarting: false }).into_response();
    }
    // Single-flight: once a switch is claimed the node is on its way out, so
    // reject a concurrent switch rather than letting two exit tasks race to
    // persist different keys.
    if state
        .switching
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (
            StatusCode::CONFLICT,
            "an active-group switch is already in progress",
        )
            .into_response();
    }
    if let Err(e) = keep.set_active_share_key(Some(&hex_key)) {
        state.switching.store(false, Ordering::SeqCst);
        tracing::error!(error = %e, "set_active_share_key failed");
        return (err_status(&e), "failed to set active group").into_response();
    }
    drop(keep);
    tracing::info!(group = %hex_key, "active group switched; restarting co-signer");
    // Exit after the response flushes; the supervisor relaunches and rebinds.
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        std::process::exit(0);
    });
    Json(ActiveGroupResponse { restarting: true }).into_response()
}

#[derive(Deserialize)]
pub struct RenameRequest {
    pub group: String,
    pub identifier: u16,
    pub name: String,
}

/// Renames a stored share.
pub async fn rename_share(
    State(state): State<AppState>,
    Json(body): Json<RenameRequest>,
) -> impl IntoResponse {
    let group = match parse_group(&body.group) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let mut keep = state.keep.lock().await;
    match keep.frost_rename_share(&group, body.identifier, &body.name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "frost_rename_share failed");
            (err_status(&e), "failed to rename share").into_response()
        }
    }
}

/// Exports a stored share, re-encrypted under `passphrase`, as a bech32
/// `kshare1…` string for backup or migration.
pub async fn export_share(
    State(state): State<AppState>,
    Json(body): Json<ExportRequest>,
) -> impl IntoResponse {
    let group = match parse_group(&body.group) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let mut keep = state.keep.lock().await;
    match keep.frost_export_share(&group, body.identifier, &body.passphrase) {
        Ok(export) => match export.to_text() {
            Ok(s) => Json(ExportResponse { export: s }).into_response(),
            Err(e) => {
                tracing::error!(error = %e, "share export encoding failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "failed to encode export").into_response()
            }
        },
        Err(e) => {
            tracing::error!(error = %e, "frost_export_share failed");
            (err_status(&e), "failed to export share").into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct ExportRequest {
    pub group: String,
    pub identifier: u16,
    pub passphrase: String,
}

#[derive(Serialize)]
pub struct ExportResponse {
    pub export: String,
}

/// Permanently deletes a stored share.
pub async fn delete_share(
    State(state): State<AppState>,
    Json(body): Json<ShareRef>,
) -> impl IntoResponse {
    // Deleting any non-active share is harmless. Deleting the share the live
    // co-signer loaded is special: the node still holds it in memory and would
    // otherwise keep signing with a share that's gone from disk. We allow it,
    // but retire the signer (below) so it can't co-sign with the orphaned
    // in-memory share until a restart re-resolves from whatever remains.
    let is_active = state.bunker.group.as_deref() == Some(body.group.as_str())
        && state.active_identifier == Some(body.identifier);
    let group = match parse_group(&body.group) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let mut keep = state.keep.lock().await;
    match keep.frost_delete_share(&group, body.identifier) {
        Ok(()) => {
            if is_active {
                // Force-disable and latch: pre_sign refuses while disabled, and
                // set_killswitch refuses to re-enable while retired.
                state.signing_enabled.store(false, Ordering::SeqCst);
                state.signer_retired.store(true, Ordering::SeqCst);
                let _ = state.events.send(Event::Log {
                    app: "frost".into(),
                    action: "co-signer retired (active share deleted)".into(),
                    success: true,
                    detail: Some("restart the service to resume with remaining shares".into()),
                });
                tracing::warn!("active share deleted; co-signer retired until restart");
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "frost_delete_share failed");
            (err_status(&e), "failed to delete share").into_response()
        }
    }
}

#[derive(Serialize)]
pub struct SigningEntryDto {
    timestamp_ms: u64,
    session: String,
    operation: String,
    participants: Vec<u16>,
    our_index: u16,
}

#[derive(Serialize)]
pub struct PinRejectionDto {
    timestamp_ms: u64,
    relay_host: String,
    reason: String,
    detail: String,
}

#[derive(Serialize)]
pub struct SigningLogResponse {
    verified: bool,
    entries: Vec<SigningEntryDto>,
    pin_rejections: Vec<PinRejectionDto>,
}

/// Returns the FROST node's tamper-evident signing audit log (network mode).
pub async fn signing_log(State(state): State<AppState>) -> impl IntoResponse {
    let Some(node) = state.node.as_ref() else {
        return Json(SigningLogResponse {
            verified: true,
            entries: Vec::new(),
            pin_rejections: Vec::new(),
        })
        .into_response();
    };
    let log = node.audit_log();
    let verified = log.verify_all();
    let mut entries: Vec<SigningEntryDto> = log
        .entries()
        .into_iter()
        .map(|e| SigningEntryDto {
            timestamp_ms: e.timestamp_ms,
            session: hex8(&e.session_id),
            operation: format!("{:?}", e.operation),
            participants: e.participant_indices,
            our_index: e.our_index,
        })
        .collect();
    entries.reverse();
    let pin_rejections = log
        .relay_pin_rejections()
        .into_iter()
        .rev()
        .map(|e| PinRejectionDto {
            timestamp_ms: e.timestamp_ms,
            relay_host: e.relay_host,
            reason: e.reason.as_str().to_string(),
            detail: e.reason.explanation().to_string(),
        })
        .collect();
    Json(SigningLogResponse {
        verified,
        entries,
        pin_rejections,
    })
    .into_response()
}

#[derive(Serialize)]
pub struct PeerDto {
    share_index: u16,
    name: Option<String>,
    online: bool,
}

#[derive(Serialize)]
pub struct PeersResponse {
    peers: Vec<PeerDto>,
    /// Co-signer peers currently online (this node is not counted).
    online: usize,
}

/// Live co-signer presence, so the UI can show readiness as a status instead of
/// reconstructing it from the activity stream. Empty in setup/single-key mode.
pub async fn peers(State(state): State<AppState>) -> impl IntoResponse {
    let Some(node) = state.node.as_ref() else {
        return Json(PeersResponse {
            peers: Vec::new(),
            online: 0,
        })
        .into_response();
    };
    let mut peers: Vec<PeerDto> = node
        .peer_status()
        .into_iter()
        .map(|(share_index, status, name, _pubkey)| PeerDto {
            share_index,
            name,
            online: status == keep_frost_net::PeerStatus::Online,
        })
        .collect();
    peers.sort_by_key(|p| p.share_index);
    let online = peers.iter().filter(|p| p.online).count();
    Json(PeersResponse { peers, online }).into_response()
}

#[derive(Serialize)]
pub struct KillswitchStatus {
    enabled: bool,
    /// True once the active share was deleted at runtime: signing is locked off
    /// until the service restarts.
    retired: bool,
}

pub async fn killswitch_status(State(state): State<AppState>) -> impl IntoResponse {
    Json(KillswitchStatus {
        enabled: state.signing_enabled.load(Ordering::SeqCst),
        retired: state.signer_retired.load(Ordering::SeqCst),
    })
}

#[derive(Deserialize)]
pub struct KillswitchRequest {
    pub enabled: bool,
}

/// Toggles co-signing live (no restart); the policy hook reads this on
/// every round.
pub async fn set_killswitch(
    State(state): State<AppState>,
    Json(body): Json<KillswitchRequest>,
) -> impl IntoResponse {
    // Hold the keep lock for the retired-check + enable so it can't interleave
    // with delete_share, which sets `signer_retired` while holding the same
    // lock. Without this, a concurrent delete could land between the check and
    // the store, re-enabling signing for a share that was just deleted.
    let _guard = state.keep.lock().await;
    // The active share was deleted; its in-memory copy must not sign again.
    if body.enabled && state.signer_retired.load(Ordering::SeqCst) {
        return (
            StatusCode::CONFLICT,
            "the active share was deleted; restart the service to resume co-signing",
        )
            .into_response();
    }
    state.signing_enabled.store(body.enabled, Ordering::SeqCst);
    crate::state::persist_signing_flag(&state.signing_flag_path, body.enabled);
    tracing::warn!(enabled = body.enabled, "co-signing toggled via kill switch");
    Json(KillswitchStatus {
        enabled: body.enabled,
        retired: state.signer_retired.load(Ordering::SeqCst),
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct ImportRequest {
    pub data: String,
    pub passphrase: String,
    pub name: Option<String>,
}

/// Imports a FROST share export (bech32 `kshare1…` or JSON) into the vault.
///
/// The share is persisted immediately and appears in `GET /api/shares`. The
/// running bunker only loads shares at startup, so signing with a newly
/// imported share requires a service restart.
pub async fn import_share(
    State(state): State<AppState>,
    Json(body): Json<ImportRequest>,
) -> impl IntoResponse {
    let export = match ShareExport::parse(body.data.trim()) {
        Ok(e) => e,
        Err(e) => {
            tracing::debug!(error = %e, "share import parse failed");
            return (StatusCode::BAD_REQUEST, "malformed share data").into_response();
        }
    };
    let name = body.name.unwrap_or_else(|| "imported".to_string());
    let mut keep = state.keep.lock().await;
    match keep.frost_import_share(&export, &body.passphrase, &name) {
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Ok(Some(warning)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "warning": warning.to_string() })),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "frost_import_share failed");
            (err_status(&e), "failed to import share").into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct ApprovalDecision {
    pub approve: bool,
}

pub async fn resolve_approval(
    State(state): State<AppState>,
    Path(id): Path<u64>,
    Json(body): Json<ApprovalDecision>,
) -> impl IntoResponse {
    let sender = match state.approvals.lock() {
        Ok(mut m) => m.remove(&id),
        // A poisoned mutex is a server-side failure, not a missing approval.
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
    };
    match sender {
        Some(tx) => match tx.send(body.approve) {
            Ok(()) => StatusCode::NO_CONTENT,
            Err(_) => StatusCode::GONE,
        },
        None => StatusCode::NOT_FOUND,
    }
}

/// Probes, replaces and clears dial relays for up to the probe budget each,
/// so only this many run at once; another is answered 429.
const PIN_PROBES_AT_ONCE: usize = 2;
/// Longest part of a requested host echoed back in an error.
const SHOWN_HOST_LEN: usize = 256;

/// What the relay-pin routes work on: the pin store the co-signer enforces,
/// and the relays this node is configured with, which are the only hosts whose
/// pins can be read, probed or changed, so the routes cannot dial anything else.
#[derive(Clone)]
pub struct RelayPinApi {
    /// The shared store, or why it could not be opened.
    pub store: Result<Arc<RelayPinStore>, Arc<str>>,
    /// Every relay this node is configured with.
    pub relays: Arc<[String]>,
    /// The relays the running co-signer uses. Empty when none is running.
    pub active_relays: Arc<[String]>,
    pub events: broadcast::Sender<Event>,
    probes: Arc<Semaphore>,
    /// Held by a replace or clear for its whole run, so one cannot see or
    /// undo the other's pin.
    changes: Arc<tokio::sync::Mutex<()>>,
}

pub fn relay_pin_routes(pins: RelayPinApi) -> axum::Router {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/api/relay-pins", get(relay_pins))
        .route("/api/relay-pins/probe", post(probe_relay_pin))
        .route("/api/relay-pins/replace", post(replace_relay_pin))
        .route("/api/relay-pins/clear", post(clear_relay_pin))
        .with_state(pins)
}

#[derive(Serialize)]
pub struct RelayPinsResponse {
    strict: bool,
    hosts: Vec<RelayPinHost>,
}

#[derive(Serialize)]
pub struct RelayPinHost {
    host: String,
    pins: Vec<String>,
}

#[derive(Deserialize)]
pub struct RelayPinRequest {
    pub host: String,
}

#[derive(Deserialize)]
pub struct ReplaceRelayPinRequest {
    pub host: String,
    /// The SPKI hash the operator saw and confirmed out of band.
    pub hash: String,
}

#[derive(Serialize)]
pub struct RelayObservation {
    relay: String,
    observed: String,
}

#[derive(Serialize)]
pub struct RelayPinProbe {
    host: String,
    /// The key each configured relay of the host presents now.
    relays: Vec<RelayObservation>,
    /// The key every one of them presents, or `None` when they differ.
    observed: Option<String>,
    pins: Vec<String>,
    /// Every relay presents a key on record.
    matches: bool,
}

#[derive(Serialize)]
pub struct RelayPinChange {
    host: String,
    old: Vec<String>,
    /// The pin on record for the host after the change, if any.
    new: Option<String>,
    /// The co-signer does not enforce a pin on this host's relays until it
    /// restarts: it is not using them now (it failed to start or refused
    /// them at startup), or a cleared host could not be pinned again.
    restart_required: bool,
    /// What happened, for the operator.
    message: String,
}

type PinError = (StatusCode, String);

fn internal(e: impl std::fmt::Display) -> PinError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

// Store edits write and fsync the pin file, so they run off the async workers.
async fn blocking<T: Send + 'static>(
    store: Arc<RelayPinStore>,
    edit: impl FnOnce(&RelayPinStore) -> keep_frost_net::Result<T> + Send + 'static,
) -> Result<T, PinError> {
    tokio::task::spawn_blocking(move || edit(&store))
        .await
        .map_err(|e| internal(format!("pin store task: {e}")))?
        .map_err(internal)
}

impl RelayPinApi {
    pub fn new(
        store: Result<Arc<RelayPinStore>, String>,
        relays: Vec<String>,
        active_relays: Vec<String>,
        events: broadcast::Sender<Event>,
    ) -> Self {
        Self {
            store: store.map_err(Arc::from),
            relays: relays.into(),
            active_relays: active_relays.into(),
            events,
            probes: Arc::new(Semaphore::new(PIN_PROBES_AT_ONCE)),
            changes: Arc::default(),
        }
    }

    fn store(&self) -> Result<&Arc<RelayPinStore>, PinError> {
        self.store
            .as_ref()
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))
    }

    fn permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, PinError> {
        self.probes.clone().try_acquire_owned().map_err(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "another relay certificate check is running; try again shortly".into(),
            )
        })
    }

    fn change_lock(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, PinError> {
        self.changes.clone().try_lock_owned().map_err(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "another relay pin change is running; try again shortly".into(),
            )
        })
    }

    /// The configured relays the co-signer would use, each with the host its
    /// pin is keyed by: `wss` relays that pass the same URL check the probe
    /// applies before dialing.
    fn usable(&self) -> impl Iterator<Item = (&String, String)> {
        self.relays
            .iter()
            .filter_map(|r| keep_frost_net::pin_host_of(r).map(|host| (r, host)))
    }

    fn configured(&self, host: &str) -> Result<Vec<String>, PinError> {
        let relays: Vec<String> = self
            .usable()
            .filter(|(_, h)| h == host)
            .map(|(r, _)| r.clone())
            .collect();
        if relays.is_empty() {
            let shown: String = host.chars().take(SHOWN_HOST_LEN).collect();
            let more = if shown.len() < host.len() { "…" } else { "" };
            return Err((
                StatusCode::NOT_FOUND,
                format!("{shown:?}{more} is not the host of a configured wss relay"),
            ));
        }
        Ok(relays)
    }

    fn pins(&self, store: &RelayPinStore, host: &str) -> Result<Vec<String>, PinError> {
        store
            .pins_for(host)
            .map(|pins| pins.iter().map(hex::encode).collect())
            .map_err(internal)
    }

    fn applies_live(&self, relays: &[String]) -> bool {
        relays.iter().all(|r| self.active_relays.contains(r))
    }

    /// The answer to an operator's change to `host`'s pins, logged. A host
    /// left without a pin, or one whose relays the running co-signer does not
    /// use, needs a restart before a pin is enforced on it; otherwise the live
    /// handshake, which shares the pins, applies `new` on its next connection.
    fn changed(
        &self,
        action: &str,
        host: &str,
        old: Vec<SpkiHash>,
        new: Option<String>,
        relays: &[String],
        detail: String,
    ) -> RelayPinChange {
        let restart_required = new.is_none() || !self.applies_live(relays);
        let mut message = detail;
        if new.is_some() {
            message.push_str(if restart_required {
                " Restart the service to apply it."
            } else {
                " The co-signer checks it on its next connection to the relay; connections \
                 already open stay up until they reconnect."
            });
        }
        let old: Vec<String> = old.iter().map(hex::encode).collect();
        let shown_new = new.as_deref().unwrap_or("none");
        tracing::warn!(host = %host, old = ?old, new = %shown_new, "relay certificate pin {action} by the operator");
        let _ = self.events.send(Event::Log {
            app: "relay pins".into(),
            action: format!("pin {action}"),
            success: true,
            detail: Some(format!("{host}: [{}] -> {shown_new}", old.join(", "))),
        });
        RelayPinChange {
            host: host.to_string(),
            old,
            new,
            restart_required,
            message,
        }
    }
}

/// Lists each configured `wss` relay host with the pins on record for it.
pub async fn relay_pins(
    State(pins): State<RelayPinApi>,
) -> Result<Json<RelayPinsResponse>, PinError> {
    list_pins(&pins).map(Json)
}

fn list_pins(pins: &RelayPinApi) -> Result<RelayPinsResponse, PinError> {
    let store = pins.store()?;
    let mut hosts: Vec<RelayPinHost> = Vec::new();
    for (_, host) in pins.usable() {
        if hosts.iter().any(|h| h.host == host) {
            continue;
        }
        hosts.push(RelayPinHost {
            pins: pins.pins(store, &host)?,
            host,
        });
    }
    Ok(RelayPinsResponse {
        strict: store.require_pinned(),
        hosts,
    })
}

/// Connects to every configured relay of a host and reports the key each
/// presents now next to the pins on record. Nothing is recorded.
pub async fn probe_relay_pin(
    State(pins): State<RelayPinApi>,
    Json(body): Json<RelayPinRequest>,
) -> Result<Json<RelayPinProbe>, PinError> {
    probe_pin(&pins, &body.host, observe).await.map(Json)
}

/// Trusts the key a host's configured relays present, in place of its pins,
/// once a fresh probe shows every one of them still presents the key the
/// operator confirmed.
pub async fn replace_relay_pin(
    State(pins): State<RelayPinApi>,
    Json(body): Json<ReplaceRelayPinRequest>,
) -> Result<Json<RelayPinChange>, PinError> {
    replace_pin(&pins, &body.host, &body.hash, observe)
        .await
        .map(Json)
}

/// Drops a configured relay host's pins, then probes its relays at once so
/// the key they present now is pinned on first use. The live handshake never
/// records a pin, so a relay the probe cannot reach stays unpinned until it is
/// trusted here or the service restarts, which the answer says. Refused under
/// strict pinning, which would refuse the host from then on.
pub async fn clear_relay_pin(
    State(pins): State<RelayPinApi>,
    Json(body): Json<RelayPinRequest>,
) -> Result<Json<RelayPinChange>, PinError> {
    clear_pin(&pins, &body.host, repin).await.map(Json)
}

// keep-web dials relays directly, so the probes do too.
async fn observe(store: Arc<RelayPinStore>, relay: String) -> keep_frost_net::Result<SpkiHash> {
    store.observe(&relay, None).await
}

// The probe records first-use pins, which writes and fsyncs the pin file, so
// it runs on a blocking thread like every other store edit.
async fn repin(
    store: Arc<RelayPinStore>,
    relays: Vec<String>,
) -> keep_frost_net::Result<Vec<ProbeSkip>> {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || handle.block_on(store.probe_skips(&relays, None)))
        .await
        .map_err(|e| keep_frost_net::FrostNetError::Transport(format!("pin store task: {e}")))?
}

/// The configured relays of `host` and what each presents now, in configured
/// order. Fails, naming the relay, if any one cannot be read.
async fn observe_host<O, F>(
    pins: &RelayPinApi,
    host: &str,
    observe: O,
) -> Result<(Vec<String>, Vec<RelayObservation>), PinError>
where
    O: Fn(Arc<RelayPinStore>, String) -> F,
    F: std::future::Future<Output = keep_frost_net::Result<SpkiHash>> + Send + 'static,
{
    let store = pins.store()?.clone();
    let relays = pins.configured(host)?;
    let _permit = pins.permit()?;
    let mut probes = tokio::task::JoinSet::new();
    for (i, relay) in relays.iter().enumerate() {
        let probe = observe(store.clone(), relay.clone());
        probes.spawn(async move { (i, probe.await) });
    }
    let mut seen = Vec::with_capacity(relays.len());
    while let Some(joined) = probes.join_next().await {
        seen.push(joined.map_err(|e| internal(format!("certificate probe task: {e}")))?);
    }
    seen.sort_by_key(|(i, _)| *i);
    let seen = seen
        .into_iter()
        .map(|(i, verdict)| {
            let relay = relays[i].clone();
            match verdict {
                Ok(hash) => Ok(RelayObservation {
                    relay,
                    observed: hex::encode(hash),
                }),
                Err(e) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("could not read the certificate of {relay}: {e}"),
                )),
            }
        })
        .collect::<Result<_, _>>()?;
    Ok((relays, seen))
}

async fn probe_pin<O, F>(
    pins: &RelayPinApi,
    host: &str,
    observe: O,
) -> Result<RelayPinProbe, PinError>
where
    O: Fn(Arc<RelayPinStore>, String) -> F,
    F: std::future::Future<Output = keep_frost_net::Result<SpkiHash>> + Send + 'static,
{
    let (_, seen) = observe_host(pins, host, observe).await?;
    let current = pins.pins(pins.store()?, host)?;
    let observed = seen
        .first()
        .map(|o| o.observed.clone())
        .filter(|first| seen.iter().all(|o| &o.observed == first));
    Ok(RelayPinProbe {
        host: host.to_string(),
        matches: seen.iter().all(|o| current.contains(&o.observed)),
        relays: seen,
        observed,
        pins: current,
    })
}

async fn replace_pin<O, F>(
    pins: &RelayPinApi,
    host: &str,
    confirmed: &str,
    observe: O,
) -> Result<RelayPinChange, PinError>
where
    O: Fn(Arc<RelayPinStore>, String) -> F,
    F: std::future::Future<Output = keep_frost_net::Result<SpkiHash>> + Send + 'static,
{
    keep_frost_net::parse_spki_hash(confirmed)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let change = pins.change_lock()?;
    let (relays, seen) = observe_host(pins, host, observe).await?;
    if let Some(differs) = seen.iter().find(|o| o.observed != confirmed) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "{} now presents {}, not the key you confirmed; check it again",
                differs.relay, differs.observed
            ),
        ));
    }
    let store = pins.store()?.clone();
    let (h, hash) = (host.to_string(), confirmed.to_string());
    // The edit owns the change lock, so a client that disconnects mid-edit
    // cannot free it for another change the edit would then overwrite.
    let old = blocking(store, move |s| {
        let _change = change;
        s.replace_pin(&h, &hash)
    })
    .await?;
    Ok(pins.changed(
        "replaced",
        host,
        old,
        Some(confirmed.to_string()),
        &relays,
        format!("Pin for {host} replaced."),
    ))
}

async fn clear_pin<R, F>(
    pins: &RelayPinApi,
    host: &str,
    repin: R,
) -> Result<RelayPinChange, PinError>
where
    R: FnOnce(Arc<RelayPinStore>, Vec<String>) -> F + Send + 'static,
    F: std::future::Future<Output = keep_frost_net::Result<Vec<ProbeSkip>>> + Send + 'static,
{
    let store = pins.store()?.clone();
    let relays = pins.configured(host)?;
    if store.require_pinned() {
        return Err((
            StatusCode::CONFLICT,
            "strict pinning is on, so a host without a pin is refused; replace its pin instead"
                .into(),
        ));
    }
    let change = pins.change_lock()?;
    let permit = pins.permit()?;
    // Detached so a client that disconnects cannot leave the host cleared but
    // never pinned again.
    let (pins, host) = (pins.clone(), host.to_string());
    tokio::spawn(async move {
        let _held = (change, permit);
        let h = host.clone();
        let old = blocking(store.clone(), move |s| s.clear_pin(&h)).await?;
        let skipped = repin(store.clone(), relays.clone()).await;
        let now = pins.pins(&store, &host)?;
        let mut problems: Vec<String> = match &skipped {
            Ok(skips) => skips.iter().map(ToString::to_string).collect(),
            Err(e) => vec![e.to_string()],
        };
        let detail = match now.first() {
            None => {
                if problems.is_empty() {
                    problems.push("no relay was pinned".into());
                }
                format!(
                    "Pin for {host} cleared, but it could not be pinned again ({}). It is \
                     checked against its CA only until you check it and trust its key here, or \
                     the service restarts.",
                    problems.join("; ")
                )
            }
            Some(hash) => {
                let mut detail = format!(
                    "Pin for {host} cleared and pinned again to the key it presents now, {hash}."
                );
                if !problems.is_empty() {
                    detail.push_str(&format!(
                        " Not every relay passed: {}.",
                        problems.join("; ")
                    ));
                }
                detail
            }
        };
        Ok(pins.changed(
            "cleared",
            &host,
            old,
            now.into_iter().next(),
            &relays,
            detail,
        ))
    })
    .await
    .map_err(|e| internal(format!("pin clear task: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::BunkerInfo;

    #[test]
    fn health_fails_only_when_the_cosigner_failed() {
        assert_eq!(health_status(&BunkerInfo::setup()), (StatusCode::OK, "ok"));
        assert_eq!(
            health_status(&BunkerInfo::cosigner_failed(
                Some("npub1g".into()),
                "no relay".into()
            )),
            (StatusCode::SERVICE_UNAVAILABLE, "co-signer-failed")
        );
    }

    const OLD: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const NEW: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    fn pin_api_with(
        dir: &std::path::Path,
        strict: bool,
        relays: &[&str],
        active: &[&str],
    ) -> RelayPinApi {
        std::fs::write(
            dir.join("cert-pins.json"),
            format!(r#"{{"relay.example.com":["{OLD}"]}}"#),
        )
        .unwrap();
        RelayPinApi::new(
            crate::bunker::open_pin_store(dir, strict),
            relays.iter().map(|r| r.to_string()).collect(),
            active.iter().map(|r| r.to_string()).collect(),
            broadcast::channel(8).0,
        )
    }

    fn pin_api(dir: &std::path::Path, strict: bool, active: &[&str]) -> RelayPinApi {
        pin_api_with(
            dir,
            strict,
            &[
                "wss://relay.example.com",
                "ws://cleartext.example.com",
                "wss://other.example.com:444",
                "wss://dot2.example.com..",
                "wss://user@userinfo.example.com",
            ],
            active,
        )
    }

    fn presents(
        hash: SpkiHash,
    ) -> impl Fn(Arc<RelayPinStore>, String) -> std::future::Ready<keep_frost_net::Result<SpkiHash>>
    {
        move |_, _| std::future::ready(Ok(hash))
    }

    fn never_dialed(
        _: Arc<RelayPinStore>,
        relay: String,
    ) -> std::future::Ready<keep_frost_net::Result<SpkiHash>> {
        panic!("{relay} must not be dialed")
    }

    fn never_repinned(
        _: Arc<RelayPinStore>,
        relays: Vec<String>,
    ) -> std::future::Ready<keep_frost_net::Result<Vec<ProbeSkip>>> {
        panic!("{relays:?} must not be dialed")
    }

    // Stands in for the startup probe recording a first-use pin.
    fn repins_to(
        hash: &'static str,
    ) -> impl FnOnce(
        Arc<RelayPinStore>,
        Vec<String>,
    ) -> std::future::Ready<keep_frost_net::Result<Vec<ProbeSkip>>> {
        move |store, _| {
            std::future::ready(
                store
                    .replace_pin("relay.example.com", hash)
                    .map(|_| Vec::new()),
            )
        }
    }

    fn saved(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join("cert-pins.json")).unwrap()
    }

    #[test]
    fn relay_pins_lists_each_usable_configured_wss_host_with_its_pins() {
        let dir = tempfile::tempdir().unwrap();
        let listed = list_pins(&pin_api(dir.path(), false, &[])).unwrap();
        let json = serde_json::to_value(&listed).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "strict": false,
                "hosts": [
                    {"host": "relay.example.com", "pins": [OLD]},
                    {"host": "other.example.com", "pins": []},
                ]
            })
        );
    }

    #[tokio::test]
    async fn a_host_that_is_not_a_usable_configured_relay_is_refused_before_dialing() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let before = saved(dir.path());
        for host in [
            "evil.example.com",
            "127.0.0.1",
            "cleartext.example.com",
            "RELAY.example.com",
            "wss://relay.example.com",
            "relay.example.com:443",
            "dot2.example.com..",
            "dot2.example.com",
            "userinfo.example.com",
        ] {
            let Err((status, _)) = probe_pin(&pins, host, never_dialed).await else {
                panic!("{host} probed");
            };
            assert_eq!(status, StatusCode::NOT_FOUND, "{host}");
            let Err((status, _)) = replace_pin(&pins, host, NEW, never_dialed).await else {
                panic!("{host} replaced");
            };
            assert_eq!(status, StatusCode::NOT_FOUND, "{host}");
            let Err((status, _)) = clear_pin(&pins, host, never_repinned).await else {
                panic!("{host} cleared");
            };
            assert_eq!(status, StatusCode::NOT_FOUND, "{host}");
        }
        assert_eq!(saved(dir.path()), before);
    }

    #[tokio::test]
    async fn a_huge_unknown_host_is_not_echoed_back_whole() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let host = "a".repeat(2 << 20);
        let Err((status, message)) = probe_pin(&pins, &host, never_dialed).await else {
            panic!("probed");
        };
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(message.len() < SHOWN_HOST_LEN + 100, "{}", message.len());
    }

    #[tokio::test]
    async fn probe_reports_the_observed_key_next_to_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let probe = probe_pin(&pins, "relay.example.com", presents([2u8; 32]))
            .await
            .unwrap();
        assert_eq!(probe.relays.len(), 1);
        assert_eq!(probe.relays[0].relay, "wss://relay.example.com");
        assert_eq!(probe.observed.as_deref(), Some(NEW));
        assert_eq!(probe.pins, vec![OLD.to_string()]);
        assert!(!probe.matches);
        let probe = probe_pin(&pins, "relay.example.com", presents([1u8; 32]))
            .await
            .unwrap();
        assert!(probe.matches);
    }

    fn by_relay(
        _: Arc<RelayPinStore>,
        relay: String,
    ) -> std::future::Ready<keep_frost_net::Result<SpkiHash>> {
        let hash = if relay.ends_with(":444") {
            [3u8; 32]
        } else {
            [2u8; 32]
        };
        std::future::ready(Ok(hash))
    }

    #[tokio::test]
    async fn every_relay_of_a_host_is_probed_and_must_present_the_confirmed_key() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api_with(
            dir.path(),
            false,
            &["wss://relay.example.com", "wss://relay.example.com:444"],
            &[],
        );
        let probe = probe_pin(&pins, "relay.example.com", by_relay)
            .await
            .unwrap();
        assert_eq!(probe.relays.len(), 2);
        assert_eq!(probe.relays[1].relay, "wss://relay.example.com:444");
        assert_eq!(probe.relays[1].observed, hex::encode([3u8; 32]));
        assert_eq!(probe.observed, None, "the relays disagree");
        assert!(!probe.matches);

        let before = saved(dir.path());
        let Err((status, message)) = replace_pin(&pins, "relay.example.com", NEW, by_relay).await
        else {
            panic!("a key one relay does not present was trusted");
        };
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(message.contains("wss://relay.example.com:444"), "{message}");
        assert_eq!(saved(dir.path()), before);
    }

    #[tokio::test]
    async fn probes_past_the_limit_are_refused_before_dialing() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let _busy = pins
            .probes
            .try_acquire_many(PIN_PROBES_AT_ONCE as u32)
            .unwrap();
        let Err((status, _)) = probe_pin(&pins, "relay.example.com", never_dialed).await else {
            panic!("probed past the limit");
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let Err((status, _)) = clear_pin(&pins, "relay.example.com", never_repinned).await else {
            panic!("cleared past the limit");
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(saved(dir.path()).contains(OLD));
    }

    #[tokio::test]
    async fn a_pin_change_while_another_runs_is_refused_before_dialing() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let _busy = pins.change_lock().unwrap();
        let Err((status, _)) = replace_pin(&pins, "relay.example.com", NEW, never_dialed).await
        else {
            panic!("replaced during another change");
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let Err((status, _)) = clear_pin(&pins, "relay.example.com", never_repinned).await else {
            panic!("cleared during another change");
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(saved(dir.path()).contains(OLD));
        probe_pin(&pins, "relay.example.com", presents([1u8; 32]))
            .await
            .expect("a probe changes nothing, so it does not wait");
    }

    #[tokio::test]
    async fn replace_refuses_a_key_other_than_the_one_presented_now() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let before = saved(dir.path());
        let Err((status, _)) =
            replace_pin(&pins, "relay.example.com", NEW, presents([3u8; 32])).await
        else {
            panic!("a key the relay no longer presents was trusted");
        };
        assert_eq!(status, StatusCode::CONFLICT);
        let Err((status, _)) =
            replace_pin(&pins, "relay.example.com", &"AB".repeat(32), never_dialed).await
        else {
            panic!("a malformed key was accepted");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(saved(dir.path()), before);
    }

    #[tokio::test]
    async fn replace_trusts_the_confirmed_key_and_says_when_a_restart_applies_it() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &[]);
        let mut events = pins.events.subscribe();
        let change = replace_pin(&pins, "relay.example.com", NEW, presents([2u8; 32]))
            .await
            .unwrap();
        assert_eq!(change.old, vec![OLD.to_string()]);
        assert_eq!(change.new.as_deref(), Some(NEW));
        assert!(change.restart_required, "no co-signer uses the relay");
        assert!(saved(dir.path()).contains(NEW) && !saved(dir.path()).contains(OLD));
        assert!(
            matches!(events.try_recv(), Ok(Event::Log { action, .. }) if action == "pin replaced")
        );

        let running = pin_api(dir.path(), false, &["wss://relay.example.com"]);
        let change = replace_pin(&running, "relay.example.com", NEW, presents([2u8; 32]))
            .await
            .unwrap();
        assert!(
            !change.restart_required,
            "the live handshake shares the pins"
        );
        assert!(change.message.contains("stay up until they reconnect"));
        let live = running.store.as_ref().unwrap().pinning();
        assert_eq!(
            live.pins().lock().unwrap().get_pins("relay.example.com"),
            &[[2u8; 32]]
        );
    }

    #[tokio::test]
    async fn clear_is_refused_under_strict_pinning() {
        let dir = tempfile::tempdir().unwrap();
        let strict = pin_api(dir.path(), true, &["wss://relay.example.com"]);
        let before = saved(dir.path());
        let Err((status, _)) = clear_pin(&strict, "relay.example.com", never_repinned).await else {
            panic!("strict pinning cleared a pin");
        };
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(saved(dir.path()), before);
    }

    #[tokio::test]
    async fn a_cleared_relay_in_use_is_pinned_again_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &["wss://relay.example.com"]);
        let change = clear_pin(&pins, "relay.example.com", repins_to(NEW))
            .await
            .unwrap();
        assert_eq!(change.old, vec![OLD.to_string()]);
        assert_eq!(change.new.as_deref(), Some(NEW));
        assert!(!change.restart_required, "{}", change.message);
        let live = pins.store.as_ref().unwrap().pinning();
        assert_eq!(
            live.pins().lock().unwrap().get_pins("relay.example.com"),
            &[[2u8; 32]]
        );
        assert!(saved(dir.path()).contains(NEW) && !saved(dir.path()).contains(OLD));
    }

    #[tokio::test]
    async fn a_cleared_relay_that_cannot_be_reached_is_reported_unpinned() {
        let dir = tempfile::tempdir().unwrap();
        let pins = pin_api(dir.path(), false, &["wss://relay.example.com"]);
        let change = clear_pin(&pins, "relay.example.com", |_, relays: Vec<String>| {
            std::future::ready(Ok(relays
                .into_iter()
                .map(|relay| ProbeSkip::Unreachable {
                    relay,
                    error: "connection refused".into(),
                })
                .collect()))
        })
        .await
        .unwrap();
        assert_eq!(change.new, None);
        assert!(change.restart_required, "nothing enforces a pin on it now");
        assert!(
            change.message.contains("could not be pinned again")
                && change.message.contains("connection refused"),
            "{}",
            change.message
        );
        assert!(!saved(dir.path()).contains("relay.example.com"));
    }

    #[test]
    fn a_pin_store_that_did_not_open_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cert-pins.json"), b"not json").unwrap();
        let pins = RelayPinApi {
            store: crate::bunker::open_pin_store(dir.path(), false).map_err(Arc::from),
            ..pin_api(tempfile::tempdir().unwrap().path(), false, &[])
        };
        let Err((status, message)) = list_pins(&pins) else {
            panic!("listed a corrupt pin store");
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(message.contains("certificate pin store"), "{message}");
    }
}
