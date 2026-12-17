// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use iced::Task;
use keep_core::relay::{normalize_relay_url, validate_relay_url};
use zeroize::Zeroizing;

use keep_core::relay::{StoredBunkerPermission, StoredPermissionDuration, StoredTimedKindGrant};

use crate::app::{
    lock_keep, save_settings, App, ToastKind, BUNKER_APPROVAL_TIMEOUT, MAX_BUNKER_LOG_ENTRIES,
};
use crate::message::Message;
use crate::screen::bunker::{
    self, ConnectedClient, DurationChoice, LogDisplayEntry, PendingApprovalDisplay,
    DURATION_OPTIONS,
};
use crate::screen::Screen;

pub(crate) fn extract_keyring(
    keep: &Arc<Mutex<Option<keep_core::Keep>>>,
) -> Result<Arc<tokio::sync::Mutex<keep_core::keyring::Keyring>>, String> {
    let guard = lock_keep(keep);
    let k = guard
        .as_ref()
        .ok_or_else(|| "Vault is locked".to_string())?;
    let kr = k.keyring();
    let slot = kr
        .get_primary()
        .ok_or_else(|| "No signing key available".to_string())?;

    let pubkey = slot.pubkey;
    let secret = Zeroizing::new(*slot.expose_secret());
    let key_type = slot.key_type;
    let name = slot.name.clone();

    let mut new_kr = keep_core::keyring::Keyring::new();
    new_kr
        .load_key(pubkey, *secret, key_type, name)
        .map_err(|e| format!("Failed to prepare keyring: {e}"))?;

    Ok(Arc::new(tokio::sync::Mutex::new(new_kr)))
}

pub(crate) enum BunkerEvent {
    Log {
        app: String,
        action: String,
        success: bool,
    },
    Approval {
        display: PendingApprovalDisplay,
        response_tx: ApprovalReply,
    },
    ApprovalTimeout {
        id: u64,
    },
    Connected {
        pubkey: String,
    },
}

// The answer slot one bunker prompt shares with the request waiting on it.
// Whichever side takes the sender first decides: the screen to answer, or
// the waiting request when it gives up. An answer therefore counts as
// delivered only when the request acts on it.
#[derive(Clone)]
pub(crate) struct ApprovalReply(pub(crate) Arc<Mutex<Option<std::sync::mpsc::Sender<bool>>>>);

impl ApprovalReply {
    pub(crate) fn new(tx: std::sync::mpsc::Sender<bool>) -> Self {
        Self(Arc::new(Mutex::new(Some(tx))))
    }

    pub(crate) fn answer(&self, approved: bool) -> bool {
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        slot.take().is_some_and(|tx| tx.send(approved).is_ok())
    }

    fn close(&self) -> bool {
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        slot.take().is_some()
    }
}

// The owner's answer, or `None` once the request stops waiting: at the
// timeout, or as soon as no card can answer it because its event was dropped
// unread when the bunker stopped. An answer the screen sent while this gave
// up is still taken: the screen sends with the slot held, so if the slot is
// already empty the answer is in the channel.
pub(crate) fn wait_for_answer(
    rx: &std::sync::mpsc::Receiver<bool>,
    reply: &ApprovalReply,
    timeout: std::time::Duration,
) -> Option<bool> {
    const SLICE: std::time::Duration = std::time::Duration::from_millis(250);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left.min(SLICE)) {
            Ok(approved) => return Some(approved),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                if !left.is_zero() && Arc::strong_count(&reply.0) > 1 =>
            {
                continue
            }
            Err(_) => break,
        }
    }
    if reply.close() {
        None
    } else {
        rx.try_recv().ok()
    }
}

pub(crate) struct DesktopCallbacks {
    pub tx: std::sync::mpsc::Sender<BunkerEvent>,
}

impl keep_nip46::types::ServerCallbacks for DesktopCallbacks {
    fn on_log(&self, event: keep_nip46::types::LogEvent) {
        let _ = self.tx.send(BunkerEvent::Log {
            app: event.app,
            action: event.action,
            success: event.success,
        });
    }

    fn request_approval(
        &self,
        request: keep_nip46::types::ApprovalRequest,
    ) -> keep_nip46::types::ApprovalResult {
        let (response_tx, response_rx) = std::sync::mpsc::channel();
        let reply = ApprovalReply::new(response_tx);
        let id = crate::app::next_approval_id();
        let display = PendingApprovalDisplay {
            id,
            app_pubkey: request.app_pubkey.to_hex(),
            app_name: request.app_name,
            method: request.method,
            event_kind: request.event_kind.map(|k| u32::from(k.as_u16())),
            event_content: request.event_content,
            requested_permissions: request.requested_permissions,
            http_auth: request.http_auth,
        };
        if self
            .tx
            .send(BunkerEvent::Approval {
                display,
                response_tx: reply.clone(),
            })
            .is_err()
        {
            return false.into();
        }
        let tx = self.tx.clone();
        tokio::task::block_in_place(|| {
            wait_for_answer(&response_rx, &reply, BUNKER_APPROVAL_TIMEOUT).unwrap_or_else(|| {
                let _ = tx.send(BunkerEvent::ApprovalTimeout { id });
                false
            })
        })
        .into()
    }

    fn on_connect(
        &self,
        pubkey: &str,
        _name: &str,
        _authorization: keep_nip46::types::ConnectAuthorization,
    ) {
        let _ = self.tx.send(BunkerEvent::Connected {
            pubkey: pubkey.to_string(),
        });
    }

    // Only a `nostrconnect://` pairing sets a connect secret here, the
    // client's own, and nothing serves it again after the pairing ends.
    fn persist_connect_secret(&self, _used: &str, _fresh: &str) -> bool {
        true
    }
}

pub(crate) struct BunkerSetup {
    pub handler: Arc<keep_nip46::SignerHandler>,
    pub event_rx: std::sync::mpsc::Receiver<BunkerEvent>,
    pub handle: tokio::task::JoinHandle<()>,
}

pub(crate) struct RunningBunker {
    pub url: String,
    pub handler: Arc<keep_nip46::SignerHandler>,
    pub event_rx: Arc<Mutex<std::sync::mpsc::Receiver<BunkerEvent>>>,
    pub handle: tokio::task::JoinHandle<()>,
    pub clients: Vec<ConnectedClient>,
    pub log: VecDeque<LogDisplayEntry>,
}

impl App {
    pub(crate) fn handle_bunker_message(
        &mut self,
        msg: crate::screen::bunker::Message,
    ) -> Task<Message> {
        let Screen::Bunker(s) = &mut self.screen else {
            return Task::none();
        };
        let Some(event) = s.update(msg) else {
            return Task::none();
        };
        use crate::screen::bunker::Event;
        match event {
            Event::AddRelay(url) => {
                if s.starting || s.running {
                    return Task::none();
                }
                if let Err(e) = validate_relay_url(&url) {
                    self.set_toast(format!("Invalid relay URL: {e}"), ToastKind::Error);
                    return Task::none();
                }
                let relay = normalize_relay_url(&url);
                if let Screen::Bunker(s) = &self.screen {
                    if s.relays.contains(&relay) || self.bunker_relays.contains(&relay) {
                        return Task::none();
                    }
                }
                if let Screen::Bunker(s) = &mut self.screen {
                    if s.relays.len() < 5 {
                        s.relay_added(relay.clone());
                        self.bunker_relays.push(relay);
                        self.save_bunker_relays();
                    }
                }
                Task::none()
            }
            Event::RemoveRelay(i) => {
                if s.starting || s.running {
                    return Task::none();
                }
                if let Screen::Bunker(s) = &mut self.screen {
                    if i < s.relays.len() {
                        s.relays.remove(i);
                        self.bunker_relays = s.relays.clone();
                        self.save_bunker_relays();
                    }
                }
                Task::none()
            }
            Event::Start => self.handle_bunker_start(),
            Event::Stop => self.handle_bunker_stop(),
            Event::Approve { id, duration_index } => {
                if self.is_kill_switch_active() {
                    self.set_toast(
                        "Kill switch is active - signing blocked".into(),
                        ToastKind::Error,
                    );
                    return Task::none();
                }

                if !self.bunker_answer_allowed(id, true) {
                    return Task::none();
                }

                if self.nostrconnect_pending.is_some() {
                    return self.handle_nostrconnect_approve();
                }

                let duration_choice = DURATION_OPTIONS
                    .get(duration_index)
                    .map(|(_, d)| *d)
                    .unwrap_or(DurationChoice::JustThisTime);

                let app_pubkey = self
                    .bunker_pending_approval
                    .as_ref()
                    .map(|a| a.app_pubkey.clone());

                // A grant for a request nobody is waiting on any more would
                // widen the client's access with nothing signed under it.
                if self.resolve_bunker_approval(id, true) != Some(true) {
                    return Task::none();
                }

                if let (Some(hex), Some(ref bunker)) = (app_pubkey, &self.bunker) {
                    let handler = bunker.handler.clone();
                    let nip46_duration = duration_choice.to_nip46();
                    return Task::perform(
                        async move {
                            if let Ok(pk) = nostr_sdk::PublicKey::from_hex(&hex) {
                                handler.update_client_duration(&pk, nip46_duration).await;
                            }
                            Ok::<(), String>(())
                        },
                        Message::BunkerPermissionUpdated,
                    );
                }
                Task::none()
            }
            Event::Reject(id) => {
                if !self.bunker_answer_allowed(id, false) {
                    return Task::none();
                }
                if self.nostrconnect_pending.is_some() {
                    return self.handle_nostrconnect_reject();
                }
                self.resolve_bunker_approval(id, false);
                Task::none()
            }
            Event::RevokeClient(i) => {
                let pubkey_hex = if let Screen::Bunker(s) = &self.screen {
                    s.clients.get(i).map(|c| c.pubkey.clone())
                } else {
                    None
                };
                if let (Some(hex), Some(ref bunker)) = (pubkey_hex, &self.bunker) {
                    let handler = bunker.handler.clone();
                    return Task::perform(
                        async move {
                            if let Ok(pk) = nostr_sdk::PublicKey::from_hex(&hex) {
                                handler.revoke_client(&pk).await;
                            }
                            Ok::<(), String>(())
                        },
                        Message::BunkerRevokeResult,
                    );
                }
                Task::none()
            }
            Event::RevokeAll => {
                if let Some(ref bunker) = self.bunker {
                    let handler = bunker.handler.clone();
                    return Task::perform(
                        async move {
                            handler.revoke_all_clients().await;
                            Ok::<(), String>(())
                        },
                        Message::BunkerRevokeResult,
                    );
                }
                Task::none()
            }
            Event::CopyUrl => {
                let Some(url) = self.bunker.as_ref().map(|b| b.url.clone()) else {
                    return Task::none();
                };
                self.start_clipboard_timer();
                iced::clipboard::write(url)
            }
            Event::UpdateAutoApproveKinds(client_idx, kinds) => {
                let pubkey_hex = if let Screen::Bunker(s) = &self.screen {
                    s.clients.get(client_idx).map(|c| c.pubkey.clone())
                } else {
                    None
                };
                if let (Some(hex), Some(ref bunker)) = (pubkey_hex, &self.bunker) {
                    let handler = bunker.handler.clone();
                    let kind_set: std::collections::HashSet<nostr_sdk::Kind> =
                        kinds.iter().map(|k| nostr_sdk::Kind::from(*k)).collect();
                    return Task::perform(
                        async move {
                            if let Ok(pk) = nostr_sdk::PublicKey::from_hex(&hex) {
                                handler.update_client_auto_kinds(&pk, kind_set).await;
                            }
                            Ok::<(), String>(())
                        },
                        Message::BunkerPermissionUpdated,
                    );
                }
                Task::none()
            }
            Event::SetClientDuration(client_idx, duration_idx) => {
                let pubkey_hex = if let Screen::Bunker(s) = &self.screen {
                    s.clients.get(client_idx).map(|c| c.pubkey.clone())
                } else {
                    None
                };
                if let (Some(hex), Some(ref bunker)) = (pubkey_hex, &self.bunker) {
                    let nip46_duration = DURATION_OPTIONS
                        .get(duration_idx)
                        .map(|(_, d)| *d)
                        .unwrap_or(DurationChoice::JustThisTime)
                        .to_nip46();
                    let handler = bunker.handler.clone();
                    return Task::perform(
                        async move {
                            if let Ok(pk) = nostr_sdk::PublicKey::from_hex(&hex) {
                                handler.update_client_duration(&pk, nip46_duration).await;
                            }
                            Ok::<(), String>(())
                        },
                        Message::BunkerPermissionUpdated,
                    );
                }
                Task::none()
            }
            Event::TogglePermission(client_idx, flag) => {
                let pubkey_hex = if let Screen::Bunker(s) = &self.screen {
                    s.clients
                        .get(client_idx)
                        .map(|c| (c.pubkey.clone(), c.permissions))
                } else {
                    None
                };
                if let (Some((hex, current_perms)), Some(ref bunker)) = (pubkey_hex, &self.bunker) {
                    let new_perms = current_perms ^ flag;
                    let handler = bunker.handler.clone();
                    return Task::perform(
                        async move {
                            if let Ok(pk) = nostr_sdk::PublicKey::from_hex(&hex) {
                                handler
                                    .update_client_permissions(
                                        &pk,
                                        keep_nip46::Permission::from_bits_truncate(new_perms),
                                    )
                                    .await;
                            }
                            Ok::<(), String>(())
                        },
                        Message::BunkerPermissionUpdated,
                    );
                }
                Task::none()
            }
        }
    }

    pub(crate) fn handle_bunker_revoke_result(
        &mut self,
        result: Result<(), String>,
    ) -> Task<Message> {
        if let Err(e) = result {
            if let Screen::Bunker(s) = &mut self.screen {
                s.error = Some(e);
            }
        }
        self.sync_bunker_clients()
    }

    pub(crate) fn handle_bunker_clients_loaded(
        &mut self,
        clients: Vec<ConnectedClient>,
    ) -> Task<Message> {
        if let Some(ref mut bunker) = self.bunker {
            bunker.clients = clients.clone();
        }
        if let Screen::Bunker(s) = &mut self.screen {
            s.clients = clients;
        }
        self.sync_bunker_permissions_to_vault();
        Task::none()
    }

    pub(crate) fn handle_bunker_permission_updated(
        &mut self,
        result: Result<(), String>,
    ) -> Task<Message> {
        if let Err(e) = result {
            if let Screen::Bunker(s) = &mut self.screen {
                s.error = Some(e);
            }
        }
        self.sync_bunker_clients()
    }

    pub(crate) fn create_bunker_screen(&self) -> bunker::State {
        if let Some(ref bunker) = self.bunker {
            bunker::State::with_state(
                true,
                Some(bunker.url.clone()),
                self.bunker_relays.clone(),
                bunker.clients.clone(),
                bunker.log.clone(),
                self.bunker_pending_approval.clone(),
            )
        } else {
            let mut state = bunker::State::new(self.bunker_relays.clone());
            state.pending_approval = self.bunker_pending_approval.clone();
            state
        }
    }

    pub(crate) fn handle_bunker_start(&mut self) -> Task<Message> {
        if self.is_kill_switch_active() {
            self.set_toast(
                "Kill switch is active - signing blocked".into(),
                ToastKind::Error,
            );
            return Task::none();
        }
        if self.bunker.is_some() {
            return Task::none();
        }

        if let Screen::Bunker(s) = &mut self.screen {
            if s.starting || s.relays.is_empty() {
                return Task::none();
            }
            s.starting = true;
            s.error = None;
        }

        let keep_arc = self.keep.clone();
        if self.bunker_relays.is_empty() {
            return Task::none();
        }
        let relay_urls = self.bunker_relays.clone();

        let stored_permissions = {
            let guard = lock_keep(&self.keep);
            guard
                .as_ref()
                .and_then(|k| {
                    let key = self
                        .active_group_pubkey_bytes()
                        .unwrap_or(keep_core::relay::GLOBAL_RELAY_KEY);
                    k.get_relay_config(&key).ok().flatten()
                })
                .map(|c| c.bunker_permissions)
                .unwrap_or_default()
        };

        let setup_arc = Arc::new(Mutex::new(None));
        self.bunker_pending_setup = Some(setup_arc.clone());
        let proxy = self.proxy_addr();
        let kill_switch = self.kill_switch.clone();
        let cert_pins = self.certificate_pins.clone();
        let keep_path = self.keep_path.clone();
        let require_pinned = self.settings.strict_cert_pinning;

        Task::perform(
            async move {
                use crate::message::ConnectionError;
                let proxy = proxy?;
                crate::frost::verify_relay_certificates(
                    &relay_urls,
                    &cert_pins,
                    &keep_path,
                    require_pinned,
                    proxy,
                )
                .await?;

                let keyring = tokio::task::spawn_blocking(move || extract_keyring(&keep_arc))
                    .await
                    .map_err(|_| ConnectionError::Other("Background task failed".to_string()))?
                    .map_err(ConnectionError::Other)?;

                let (event_tx, event_rx) = std::sync::mpsc::channel();
                let callbacks: Arc<dyn keep_nip46::types::ServerCallbacks> =
                    Arc::new(DesktopCallbacks { tx: event_tx });

                // Enforce the SPKI pin inside the handshake of the socket that
                // carries remote-signing traffic, not only on the probe above.
                // The set is shared, not snapshotted, so a pin staged or cleared
                // in Settings takes effect on the next full handshake; the
                // verifier only ever reads it, so a reconnect cannot re-add a pin
                // the user just cleared.
                let pinning = keep_frost_net::TlsPinning::new(cert_pins, require_pinned);
                let config = keep_nip46::ServerConfig {
                    rate_limit: Some(keep_nip46::RateLimitConfig::conservative()),
                    kill_switch: Some(kill_switch),
                    tls_pinning: Some(pinning),
                    ..Default::default()
                };
                let mut server = keep_nip46::Server::new_with_config_and_proxy(
                    keyring,
                    None,
                    None,
                    &relay_urls,
                    Some(callbacks),
                    config,
                    proxy,
                )
                .await
                .map_err(|e| ConnectionError::Other(format!("Failed to start bunker: {e}")))?;

                let handler = server.handler();
                let url = server.bunker_url();

                Self::restore_bunker_permissions(&handler, &stored_permissions).await;

                let handle = tokio::spawn(async move {
                    if let Err(e) = server.run().await {
                        tracing::error!(error = %e, "bunker server error");
                    }
                });

                let mut guard = match setup_arc.lock() {
                    Ok(g) => g,
                    Err(e) => e.into_inner(),
                };
                *guard = Some(BunkerSetup {
                    handler,
                    event_rx,
                    handle,
                });

                Ok(url)
            },
            Message::BunkerStartResult,
        )
    }

    fn set_bunker_error(&mut self, msg: String) {
        self.set_toast(msg.clone(), ToastKind::Error);
        if let Screen::Bunker(s) = &mut self.screen {
            s.starting = false;
            s.error = Some(msg);
        }
    }

    pub(crate) fn handle_bunker_start_result(
        &mut self,
        result: Result<String, crate::message::ConnectionError>,
    ) -> Task<Message> {
        match result {
            Ok(url) => {
                let setup = match self.bunker_pending_setup.take() {
                    Some(arc) => match arc.lock() {
                        Ok(mut guard) => guard.take(),
                        Err(_) => {
                            self.set_bunker_error(
                                "Internal error: bunker setup state corrupted".into(),
                            );
                            return Task::none();
                        }
                    },
                    None => None,
                };

                let Some(setup) = setup else {
                    self.set_bunker_error("Internal error: bunker setup missing".into());
                    return Task::none();
                };

                self.bunker = Some(RunningBunker {
                    url: url.clone(),
                    handler: setup.handler,
                    event_rx: Arc::new(Mutex::new(setup.event_rx)),
                    handle: setup.handle,
                    clients: Vec::new(),
                    log: VecDeque::new(),
                });

                self.settings.bunker_auto_start = true;
                save_settings(&self.keep_path, &self.settings);

                if let Screen::Bunker(s) = &mut self.screen {
                    s.running = true;
                    s.starting = false;
                    s.qr_data = iced::widget::qr_code::Data::new(&url).ok();
                    s.url = Some(url);
                    s.error = None;
                }
                return self.sync_bunker_clients();
            }
            Err(crate::message::ConnectionError::PinMismatch(mismatch)) => {
                self.bunker_pending_setup = None;
                let msg = format!(
                    "Certificate pin mismatch for {}: expected {}, got {}",
                    mismatch.hostname, mismatch.expected, mismatch.actual
                );
                self.pin_mismatch = Some(mismatch);
                self.bunker_cert_pin_failed = true;
                self.set_bunker_error(msg);
            }
            Err(e) => {
                self.bunker_pending_setup = None;
                self.bunker_cert_pin_failed = false;
                self.set_bunker_error(format!("{e}"));
            }
        }
        Task::none()
    }

    // Whether an answer naming `id` may be taken: only while that prompt is
    // the one pending, and for Approve only once it has been on screen for
    // `APPROVE_SETTLE`, so a click aimed at the card it replaced does not
    // approve it.
    pub(crate) fn bunker_answer_allowed(&self, id: u64, approved: bool) -> bool {
        if self.bunker_pending_approval.as_ref().map(|p| p.id) != Some(id) {
            return false;
        }
        !approved
            || self
                .bunker_approval_shown_at
                .is_some_and(|shown| shown.elapsed() >= crate::app::APPROVE_SETTLE)
    }

    // Answers the bunker prompt `id` names. `None` when the answer is not
    // taken, otherwise whether the waiting request received it.
    pub(crate) fn resolve_bunker_approval(&mut self, id: u64, approved: bool) -> Option<bool> {
        if !self.bunker_answer_allowed(id, approved) {
            return None;
        }
        let delivered = self
            .bunker_approval_tx
            .take()
            .is_some_and(|reply| reply.answer(approved));
        self.clear_bunker_approval();
        Some(delivered)
    }

    pub(crate) fn show_bunker_approval(
        &mut self,
        display: PendingApprovalDisplay,
        response_tx: ApprovalReply,
    ) {
        if let Some(prev) = self.bunker_approval_tx.take() {
            prev.answer(false);
        }
        // A pending nostrconnect request shares the card. It cannot be
        // approved while the bunker runs, and an answer to the new card must
        // not reach it.
        self.nostrconnect_pending = None;
        self.notify_bunker_approval(&display);
        self.bunker_pending_approval = Some(display.clone());
        self.bunker_approval_tx = Some(response_tx);
        self.bunker_approval_shown_at = Some(std::time::Instant::now());
        if let Screen::Bunker(s) = &mut self.screen {
            s.approval_shown(display);
        }
    }

    // A timeout clears only the prompt it belongs to: by the time it is
    // handled the next request's prompt may already be on screen.
    pub(crate) fn bunker_approval_timed_out(&mut self, id: u64) {
        if self.bunker_pending_approval.as_ref().map(|p| p.id) == Some(id) {
            self.bunker_approval_tx = None;
            self.clear_bunker_approval();
        }
    }

    pub(crate) fn clear_bunker_approval(&mut self) {
        self.bunker_pending_approval = None;
        self.bunker_approval_shown_at = None;
        if let Screen::Bunker(s) = &mut self.screen {
            s.approval_cleared();
        }
    }

    pub(crate) fn stop_bunker(&mut self) {
        if let Some(reply) = self.bunker_approval_tx.take() {
            reply.answer(false);
        }
        self.bunker_pending_approval = None;
        self.bunker_approval_shown_at = None;
        self.nostrconnect_pending = None;

        if let Some(bunker) = self.bunker.take() {
            bunker.handle.abort();
        }
    }

    pub(crate) fn handle_bunker_stop(&mut self) -> Task<Message> {
        self.stop_bunker();
        self.settings.bunker_auto_start = false;
        save_settings(&self.keep_path, &self.settings);
        if let Screen::Bunker(s) = &mut self.screen {
            s.running = false;
            s.starting = false;
            s.url = None;
            s.clients.clear();
            s.pending_approval = None;
        }
        self.set_toast("Bunker stopped".into(), ToastKind::Success);
        Task::none()
    }

    pub(crate) fn poll_bunker_events(&mut self) -> Task<Message> {
        let events: Vec<BunkerEvent> = {
            let Some(ref bunker) = self.bunker else {
                return Task::none();
            };
            let Ok(rx) = bunker.event_rx.lock() else {
                return Task::none();
            };
            rx.try_iter().collect()
        };

        let mut needs_sync = false;
        for event in events {
            match event {
                BunkerEvent::Connected { pubkey } => {
                    let already_known = self
                        .bunker
                        .as_ref()
                        .is_some_and(|b| b.clients.iter().any(|c| c.pubkey == pubkey));
                    if !already_known {
                        needs_sync = true;
                    }
                }
                BunkerEvent::Log {
                    app,
                    action,
                    success,
                } => {
                    let Some(ref mut bunker) = self.bunker else {
                        continue;
                    };
                    let entry = LogDisplayEntry {
                        app,
                        action,
                        success,
                    };
                    if bunker.log.len() >= MAX_BUNKER_LOG_ENTRIES {
                        bunker.log.pop_front();
                    }
                    bunker.log.push_back(entry.clone());
                    if let Screen::Bunker(s) = &mut self.screen {
                        if s.log.len() >= MAX_BUNKER_LOG_ENTRIES {
                            s.log.pop_front();
                        }
                        s.log.push_back(entry);
                    }
                }
                BunkerEvent::Approval {
                    display,
                    response_tx,
                } => self.show_bunker_approval(display, response_tx),
                BunkerEvent::ApprovalTimeout { id } => self.bunker_approval_timed_out(id),
            }
        }
        if needs_sync {
            self.sync_bunker_clients()
        } else {
            Task::none()
        }
    }

    pub(crate) fn sync_bunker_permissions_to_vault(&self) {
        let Some(ref bunker) = self.bunker else {
            return;
        };
        let stored = remembered_clients_to_stored(&bunker.clients);
        self.update_relay_config(|config| config.bunker_permissions = stored);
    }

    pub(crate) async fn restore_bunker_permissions(
        handler: &Arc<keep_nip46::SignerHandler>,
        stored: &[StoredBunkerPermission],
    ) {
        // Pure mapping (malformed pubkey skip) lives in `PreGrantedApp::from_stored`;
        // the Session/expired/capacity-skip decision lives in
        // `PermissionManager::restore_persisted` via `SignerHandler::restore_client`.
        // Keeping both responsibilities out of this loop is what closes #510.
        for app in stored
            .iter()
            .filter_map(keep_nip46::PreGrantedApp::from_stored)
        {
            handler
                .restore_client(
                    app.pubkey,
                    app.name,
                    app.permissions,
                    app.auto_approve_kinds,
                    app.duration,
                    app.connected_at,
                    app.timed_kind_grants,
                    app.explicitly_remembered,
                )
                .await;
        }
    }

    pub(crate) fn sync_bunker_clients(&self) -> Task<Message> {
        let Some(ref bunker) = self.bunker else {
            return Task::none();
        };
        let handler = bunker.handler.clone();
        Task::perform(
            async move {
                handler
                    .list_clients()
                    .await
                    .into_iter()
                    .map(|app| {
                        let duration_str = match app.duration {
                            keep_nip46::PermissionDuration::Session => "Session".into(),
                            keep_nip46::PermissionDuration::Seconds(s) if s < 3600 => {
                                format!("{}m", s / 60)
                            }
                            keep_nip46::PermissionDuration::Seconds(s) if s < 86400 => {
                                format!("{}h", s / 3600)
                            }
                            keep_nip46::PermissionDuration::Seconds(s) => {
                                format!("{}d", s / 86400)
                            }
                            keep_nip46::PermissionDuration::Forever => "Forever".into(),
                        };
                        let duration_seconds = match app.duration {
                            keep_nip46::PermissionDuration::Seconds(s) => Some(s),
                            _ => None,
                        };
                        ConnectedClient {
                            pubkey: app.pubkey.to_hex(),
                            name: app.name,
                            permissions: app.permissions.bits(),
                            auto_approve_kinds: app
                                .auto_approve_kinds
                                .iter()
                                .map(|k| k.as_u16())
                                .collect(),
                            request_count: app.request_count,
                            duration: duration_str,
                            duration_seconds,
                            connected_at: app.connected_at.as_secs(),
                            timed_kind_grants: app
                                .timed_kind_grants
                                .iter()
                                .map(|(k, &expiry)| (k.as_u16(), expiry))
                                .collect(),
                            explicitly_remembered: app.explicitly_remembered,
                        }
                    })
                    .collect()
            },
            Message::BunkerClientsLoaded,
        )
    }
}

/// Map the connected-client list to the vault's persisted bunker permissions,
/// keeping only clients the user explicitly remembered. A bare connection or a
/// kind seeded at connect is not durable, so it must re-present
/// the connect secret via a fresh `connect` after a restart. Pure so the persist
/// gate can be tested independently of `App`.
pub(crate) fn remembered_clients_to_stored(
    clients: &[ConnectedClient],
) -> Vec<StoredBunkerPermission> {
    clients
        .iter()
        .filter(|c| c.duration != "Session" && c.explicitly_remembered)
        .map(|c| StoredBunkerPermission {
            pubkey_hex: c.pubkey.clone(),
            name: c.name.clone(),
            permissions: c.permissions,
            auto_approve_kinds: c.auto_approve_kinds.clone(),
            duration: match c.duration.as_str() {
                "Forever" => StoredPermissionDuration::Forever,
                _ => c
                    .duration_seconds
                    .map(StoredPermissionDuration::Seconds)
                    .unwrap_or(StoredPermissionDuration::Session),
            },
            connected_at: c.connected_at,
            timed_kind_grants: c
                .timed_kind_grants
                .iter()
                .map(|&(kind, expires_at)| StoredTimedKindGrant { kind, expires_at })
                .collect(),
            explicitly_remembered: Some(c.explicitly_remembered),
            kinds_vetted: true,
            paired: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(pubkey: &str, remembered: bool) -> ConnectedClient {
        ConnectedClient {
            pubkey: pubkey.to_string(),
            name: "app".into(),
            permissions: 3,
            auto_approve_kinds: vec![1],
            request_count: 0,
            duration: "Forever".into(),
            duration_seconds: None,
            connected_at: 100,
            timed_kind_grants: Vec::new(),
            explicitly_remembered: remembered,
        }
    }

    #[test]
    fn only_remembered_clients_are_persisted() {
        let clients = vec![client("aa", true), client("bb", false)];
        let stored = remembered_clients_to_stored(&clients);
        assert_eq!(stored.len(), 1, "the un-remembered client is dropped");
        assert_eq!(stored[0].pubkey_hex, "aa");
        assert_eq!(stored[0].explicitly_remembered, Some(true));
    }

    #[test]
    fn session_clients_are_skipped_even_if_remembered() {
        let mut c = client("aa", true);
        c.duration = "Session".into();
        assert!(remembered_clients_to_stored(&[c]).is_empty());
    }
}
