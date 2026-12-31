// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nostr_sdk::prelude::*;

use keep_core::relay::TIMESTAMP_TWEAK_RANGE;

use crate::error::{AgentError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
}

pub struct PendingSession {
    request_id: String,
    signer_pubkey: PublicKey,
    relay_url: String,
    client_keys: Keys,
    client: Client,
    proxy: Option<SocketAddr>,
    connect_sent: AtomicBool,
}

impl PendingSession {
    pub async fn new(bunker_url: &str, timeout: Duration) -> Result<Self> {
        Self::new_with_proxy(bunker_url, timeout, None).await
    }

    pub async fn new_with_proxy(
        bunker_url: &str,
        timeout: Duration,
        proxy: Option<SocketAddr>,
    ) -> Result<Self> {
        let (signer_pubkey, relay_url, _) = AgentClient::parse_bunker_url(bunker_url)?;

        let client_keys = Keys::generate();
        let client = relay_client(&client_keys);

        client
            .pool()
            .add_relay(&relay_url, relay_opts(proxy))
            .await
            .map_err(|e| AgentError::Connection(e.to_string()))?;

        client.connect().await;
        wait_for_relay_connection(&client, &relay_url, timeout).await?;

        let request_id = generate_uuid();

        Ok(Self {
            request_id,
            signer_pubkey,
            relay_url,
            client_keys,
            client,
            proxy,
            connect_sent: AtomicBool::new(false),
        })
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn approval_url(&self) -> String {
        let encoded_relay = urlencoding::encode(&self.relay_url);
        format!(
            "nostrconnect://{}?relay={}&metadata={}",
            self.client_keys.public_key().to_hex(),
            encoded_relay,
            urlencoding::encode("{\"name\":\"Keep Agent\"}")
        )
    }

    async fn send_connect_once(&self) -> Result<()> {
        if self.connect_sent.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        let request = serde_json::json!({
            "id": &self.request_id,
            "method": "connect",
            "params": [self.signer_pubkey.to_hex()]
        });

        let encrypted = nip44::encrypt(
            self.client_keys.secret_key(),
            &self.signer_pubkey,
            request.to_string(),
            nip44::Version::default(),
        )
        .map_err(|e| AgentError::Nostr(e.to_string()))?;

        let tags = vec![Tag::public_key(self.signer_pubkey)];
        let unsigned = UnsignedEvent::new(
            self.client_keys.public_key(),
            Timestamp::tweaked(TIMESTAMP_TWEAK_RANGE),
            Kind::NostrConnect,
            tags,
            encrypted,
        );
        let event = unsigned
            .sign(&self.client_keys)
            .await
            .map_err(|e| AgentError::Nostr(e.to_string()))?;

        self.client
            .send_event(&event)
            .await
            .map_err(|e| AgentError::Nostr(e.to_string()))?;

        Ok(())
    }

    pub async fn poll(&self, timeout: Duration) -> Result<ApprovalStatus> {
        self.send_connect_once().await?;

        let filter = Filter::new()
            .kind(Kind::NostrConnect)
            .author(self.signer_pubkey)
            .pubkey(self.client_keys.public_key())
            .since(Timestamp::now() - Duration::from_secs(10));

        let mut stream = self
            .client
            .pool()
            .stream_events(filter, timeout, ReqExitPolicy::WaitForEventsAfterEOSE(1))
            .await
            .map_err(|e| AgentError::Nostr(e.to_string()))?;

        let result = tokio::time::timeout(timeout, async {
            while let Some(event) = stream.next().await {
                if !is_from_signer(&event, &self.signer_pubkey) {
                    continue;
                }
                let Ok(decrypted) = nip44::decrypt(
                    self.client_keys.secret_key(),
                    &self.signer_pubkey,
                    &event.content,
                ) else {
                    continue;
                };
                let parsed: serde_json::Value = serde_json::from_str(&decrypted)
                    .map_err(|e| AgentError::Serialization(e.to_string()))?;

                let Some(id) = parsed.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                if id != self.request_id {
                    continue;
                }
                if let Some(error) = parsed.get("error") {
                    if !error.is_null() {
                        return Ok(ApprovalStatus::Denied);
                    }
                }
                if parsed.get("result").is_some() {
                    return Ok(ApprovalStatus::Approved);
                }
            }
            Ok(ApprovalStatus::Pending)
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Ok(ApprovalStatus::Pending),
        }
    }

    pub async fn wait_for_approval(&self, timeout: Duration) -> Result<AgentClient> {
        let start = std::time::Instant::now();
        let poll_interval = Duration::from_secs(2);

        while start.elapsed() < timeout {
            match self.poll(poll_interval).await? {
                ApprovalStatus::Approved => {
                    let mut client = AgentClient {
                        signer_pubkey: self.signer_pubkey,
                        relay_url: self.relay_url.clone(),
                        client_keys: self.client_keys.clone(),
                        client: self.client.clone(),
                        proxy: self.proxy,
                    };
                    let _ = client.switch_relays().await;
                    return Ok(client);
                }
                ApprovalStatus::Denied => {
                    return Err(AgentError::AuthFailed("Session request denied".into()));
                }
                ApprovalStatus::Pending => {}
            }
        }

        Err(AgentError::Connection("Approval timeout".into()))
    }

    pub async fn disconnect(&self) {
        self.client.disconnect().await;
    }
}

pub struct AgentClient {
    signer_pubkey: PublicKey,
    relay_url: String,
    client_keys: Keys,
    client: Client,
    proxy: Option<SocketAddr>,
}

impl AgentClient {
    pub async fn connect(bunker_url: &str, timeout: Duration) -> Result<Self> {
        Self::connect_with_proxy(bunker_url, timeout, None).await
    }

    pub async fn connect_with_proxy(
        bunker_url: &str,
        timeout: Duration,
        proxy: Option<SocketAddr>,
    ) -> Result<Self> {
        let (signer_pubkey, relay_url, secret) = Self::parse_bunker_url(bunker_url)?;

        let client_keys = Keys::generate();
        let client = relay_client(&client_keys);

        client
            .pool()
            .add_relay(&relay_url, relay_opts(proxy))
            .await
            .map_err(|e| AgentError::Connection(e.to_string()))?;

        client.connect().await;
        wait_for_relay_connection(&client, &relay_url, timeout).await?;

        let mut agent_client = Self {
            signer_pubkey,
            relay_url,
            client_keys,
            client,
            proxy,
        };

        agent_client.send_connect(secret.as_deref()).await?;
        let _ = agent_client.switch_relays().await;

        Ok(agent_client)
    }

    fn parse_bunker_url(url: &str) -> Result<(PublicKey, String, Option<String>)> {
        if !url.starts_with("bunker://") {
            return Err(AgentError::Connection("Invalid bunker URL format".into()));
        }

        let rest = &url[9..];
        let (pubkey_part, query) = rest.split_once('?').unwrap_or((rest, ""));

        let signer_pubkey = PublicKey::from_bech32(pubkey_part)
            .or_else(|_| PublicKey::from_hex(pubkey_part))
            .map_err(|e| AgentError::Connection(format!("Invalid pubkey: {e}")))?;

        let mut relay_url = None;
        let mut secret = None;

        for param in query.split('&') {
            if let Some((key, value)) = param.split_once('=') {
                match key {
                    "relay" => {
                        relay_url = Some(
                            urlencoding::decode(value)
                                .map_err(|e| AgentError::Connection(e.to_string()))?
                                .to_string(),
                        );
                    }
                    "secret" => {
                        secret = Some(value.to_string());
                    }
                    _ => {}
                }
            }
        }

        let relay_url = relay_url.ok_or_else(|| {
            AgentError::Connection("Missing relay parameter in bunker URL".into())
        })?;

        keep_core::relay::validate_relay_url(&relay_url)
            .map_err(|e| AgentError::Connection(format!("Invalid relay URL: {e}")))?;

        Ok((signer_pubkey, relay_url, secret))
    }

    async fn send_connect(&self, secret: Option<&str>) -> Result<()> {
        let params = match secret {
            Some(s) => vec![self.signer_pubkey.to_hex(), s.to_string()],
            None => vec![self.signer_pubkey.to_hex()],
        };

        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "connect",
            "params": params
        });

        let response = self.send_request(&request.to_string()).await?;

        let parsed: serde_json::Value = serde_json::from_str(&response)
            .map_err(|e| AgentError::Serialization(e.to_string()))?;

        if let Some(error) = parsed.get("error") {
            if !error.is_null() {
                return Err(AgentError::AuthFailed(error.to_string()));
            }
        }

        Ok(())
    }

    pub async fn get_public_key(&self) -> Result<String> {
        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "get_public_key",
            "params": []
        });

        let response = self.send_request(&request.to_string()).await?;
        Self::extract_result(&response)
    }

    pub async fn sign_event(&self, event_json: &str) -> Result<String> {
        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "sign_event",
            "params": [event_json]
        });

        let response = self.send_request(&request.to_string()).await?;
        Self::extract_result(&response)
    }

    pub async fn nip44_encrypt(&self, pubkey: &str, plaintext: &str) -> Result<String> {
        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "nip44_encrypt",
            "params": [pubkey, plaintext]
        });

        let response = self.send_request(&request.to_string()).await?;
        Self::extract_result(&response)
    }

    pub async fn nip44_decrypt(&self, pubkey: &str, ciphertext: &str) -> Result<String> {
        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "nip44_decrypt",
            "params": [pubkey, ciphertext]
        });

        let response = self.send_request(&request.to_string()).await?;
        Self::extract_result(&response)
    }

    pub async fn ping(&self) -> Result<bool> {
        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "ping",
            "params": []
        });

        let response = self.send_request(&request.to_string()).await?;

        let parsed: serde_json::Value = serde_json::from_str(&response)
            .map_err(|e| AgentError::Serialization(e.to_string()))?;

        if let Some(result) = parsed.get("result") {
            if let Some(s) = result.as_str() {
                return Ok(s == "pong");
            }
        }

        Ok(false)
    }

    pub async fn switch_relays(&mut self) -> Result<Option<Vec<String>>> {
        let request = serde_json::json!({
            "id": generate_uuid(),
            "method": "switch_relays",
            "params": []
        });

        let response = self.send_request(&request.to_string()).await?;
        let parsed: serde_json::Value = serde_json::from_str(&response)
            .map_err(|e| AgentError::Serialization(e.to_string()))?;

        if let Some(error) = parsed.get("error") {
            if !error.is_null() {
                return Err(AgentError::Nostr(error.to_string()));
            }
        }

        let result = parsed
            .get("result")
            .ok_or_else(|| AgentError::Serialization("Missing result field".into()))?;

        if result.is_null() || (result.is_string() && result.as_str() == Some("null")) {
            return Ok(None);
        }

        let relays: Vec<String> = if result.is_string() {
            serde_json::from_str(result.as_str().expect("guarded by is_string check"))
                .map_err(|e| AgentError::Serialization(format!("Invalid relay list: {e}")))?
        } else if result.is_array() {
            serde_json::from_value(result.clone())
                .map_err(|e| AgentError::Serialization(format!("Invalid relay list: {e}")))?
        } else {
            return Err(AgentError::Serialization(
                "Unexpected switch_relays result format".into(),
            ));
        };

        if relays.is_empty() {
            return Ok(None);
        }

        let valid_relays: Vec<String> = relays
            .into_iter()
            .filter(|r| keep_core::relay::validate_relay_url(r).is_ok())
            .collect();

        if valid_relays.is_empty() {
            return Ok(None);
        }

        self.client.disconnect().await;
        self.client.remove_all_relays().await;
        let added = add_proxied_relays(&self.client, &valid_relays, self.proxy).await;
        if added.is_empty() {
            return Err(AgentError::Connection(
                "Failed to add any relay during switch".into(),
            ));
        }
        self.client.connect().await;
        wait_for_any_relay_connection(&self.client, &added, Duration::from_secs(10)).await?;

        self.relay_url = added[0].clone();

        Ok(Some(added))
    }

    async fn send_request(&self, content: &str) -> Result<String> {
        let request_id = {
            let parsed: serde_json::Value = serde_json::from_str(content)
                .map_err(|e| AgentError::Serialization(e.to_string()))?;
            parsed
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        };

        let encrypted = nip44::encrypt(
            self.client_keys.secret_key(),
            &self.signer_pubkey,
            content,
            nip44::Version::default(),
        )
        .map_err(|e| AgentError::Nostr(e.to_string()))?;

        let tags = vec![Tag::public_key(self.signer_pubkey)];
        let unsigned = UnsignedEvent::new(
            self.client_keys.public_key(),
            Timestamp::tweaked(TIMESTAMP_TWEAK_RANGE),
            Kind::NostrConnect,
            tags,
            encrypted,
        );
        let event = unsigned
            .sign(&self.client_keys)
            .await
            .map_err(|e| AgentError::Nostr(e.to_string()))?;

        self.client
            .send_event(&event)
            .await
            .map_err(|e| AgentError::Nostr(e.to_string()))?;

        let filter = Filter::new()
            .kind(Kind::NostrConnect)
            .author(self.signer_pubkey)
            .pubkey(self.client_keys.public_key())
            .since(Timestamp::now() - Duration::from_secs(10));

        let mut stream = self
            .client
            .pool()
            .stream_events(
                filter,
                Duration::from_secs(30),
                ReqExitPolicy::WaitForEventsAfterEOSE(5),
            )
            .await
            .map_err(|e| AgentError::Nostr(e.to_string()))?;

        let result = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(event) = stream.next().await {
                if !is_from_signer(&event, &self.signer_pubkey) {
                    continue;
                }
                let Ok(decrypted) = nip44::decrypt(
                    self.client_keys.secret_key(),
                    &self.signer_pubkey,
                    &event.content,
                ) else {
                    continue;
                };
                if let Some(ref expected_id) = request_id {
                    // Only accept a well-formed response whose id matches. An
                    // unparseable payload is not our response, so keep waiting
                    // rather than returning malformed content as valid (previously
                    // a parse failure fell through to the return below).
                    let Ok(resp) = serde_json::from_str::<serde_json::Value>(&decrypted) else {
                        continue;
                    };
                    if resp.get("id").and_then(|v| v.as_str()) != Some(expected_id) {
                        continue;
                    }
                }
                return Ok(decrypted);
            }
            Err(AgentError::Connection("No response received".into()))
        })
        .await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(AgentError::Connection("Response timeout".into())),
        }
    }

    fn extract_result(response: &str) -> Result<String> {
        let parsed: serde_json::Value =
            serde_json::from_str(response).map_err(|e| AgentError::Serialization(e.to_string()))?;

        if let Some(error) = parsed.get("error") {
            if !error.is_null() {
                return Err(AgentError::Nostr(error.to_string()));
            }
        }

        parsed
            .get("result")
            .map(|v| {
                if v.is_string() {
                    v.as_str().expect("guarded by is_string check").to_string()
                } else {
                    v.to_string()
                }
            })
            .ok_or_else(|| AgentError::Serialization("Missing result field".into()))
    }

    pub fn signer_pubkey(&self) -> &PublicKey {
        &self.signer_pubkey
    }

    pub fn client_pubkey(&self) -> PublicKey {
        self.client_keys.public_key()
    }

    pub async fn disconnect(&self) {
        let _ = self.client.disconnect().await;
    }
}

async fn wait_for_relay_connection(
    client: &Client,
    relay_url: &str,
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, async {
        loop {
            if let Ok(relay) = client.relay(relay_url).await {
                if matches!(relay.status(), RelayStatus::Connected) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| AgentError::Connection("Relay connection timeout".into()))
}

async fn wait_for_any_relay_connection(
    client: &Client,
    relays: &[String],
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, async {
        loop {
            for relay in relays {
                if let Ok(r) = client.relay(relay).await {
                    if matches!(r.status(), RelayStatus::Connected) {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| AgentError::Connection("Relay connection timeout".into()))
}

pub fn loopback_proxy(port: u16) -> Result<SocketAddr> {
    if port == 0 {
        return Err(AgentError::Connection("Invalid proxy port".into()));
    }
    Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}

fn relay_client(keys: &Keys) -> Client {
    Client::builder()
        .signer(keys.clone())
        .websocket_transport(crate::relay_transport::ScreenedTransport::default())
        .build()
}

fn relay_opts(proxy: Option<SocketAddr>) -> RelayOptions {
    let opts = RelayOptions::default()
        .reconnect(true)
        .ping(true)
        .retry_interval(Duration::from_secs(10))
        .adjust_retry_interval(true)
        .ban_relay_on_mismatch(true)
        .max_avg_latency(Some(Duration::from_secs(3)));

    match proxy {
        Some(addr) => opts.connection_mode(ConnectionMode::Proxy(addr)),
        None => opts,
    }
}

/// Re-add `relays` to `client`'s pool with `proxy` applied, returning those that
/// were added. Isolated from `switch_relays` so the proxy-preservation invariant
/// (a signer-driven relay switch must never fall back to a direct connection and
/// deanonymize traffic) stays unit-testable without a live signer.
async fn add_proxied_relays(
    client: &Client,
    relays: &[String],
    proxy: Option<SocketAddr>,
) -> Vec<String> {
    let opts = relay_opts(proxy);
    let mut added = Vec::new();
    for relay in relays {
        if client.pool().add_relay(relay, opts.clone()).await.is_ok() {
            added.push(relay.clone());
        }
    }
    added
}

/// Whether an event is the signer's own answer. Both sides share one encryption
/// key, so without the signature check a relay could return this client's own
/// request under the signer's key.
fn is_from_signer(event: &Event, signer: &PublicKey) -> bool {
    event.kind == Kind::NostrConnect && event.pubkey == *signer && event.verify().is_ok()
}

fn generate_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_event_the_signer_signed_is_its_answer() {
        let client = Keys::generate();
        let signer = Keys::generate();
        let sign = |kind: Kind, keys: &Keys| EventBuilder::new(kind, "").sign_with_keys(keys);
        let signer_key = signer.public_key();

        let genuine = sign(Kind::NostrConnect, &signer).unwrap();
        assert!(is_from_signer(&genuine, &signer_key));
        let other_kind = sign(Kind::TextNote, &signer).unwrap();
        assert!(!is_from_signer(&other_kind, &signer_key));

        let mut own_request = sign(Kind::NostrConnect, &client).unwrap();
        assert!(!is_from_signer(&own_request, &signer_key));
        own_request.pubkey = signer_key;
        assert!(!is_from_signer(&own_request, &signer_key));
    }

    #[test]
    fn test_uuid_generation() {
        let uuid1 = generate_uuid();
        let uuid2 = generate_uuid();
        assert_ne!(uuid1, uuid2);
        assert_eq!(uuid1.len(), 36);
    }

    #[test]
    fn test_loopback_proxy_rejects_port_zero() {
        assert!(loopback_proxy(0).is_err());
    }

    #[test]
    fn test_loopback_proxy_builds_localhost() {
        let addr = loopback_proxy(9050).unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(addr.to_string(), "127.0.0.1:9050");
    }

    #[tokio::test]
    async fn test_relay_opts_applies_proxy_to_pool_relay() {
        let proxy = loopback_proxy(9050).unwrap();
        let client = Client::new(Keys::generate());
        client
            .pool()
            .add_relay("wss://relay.example.com", relay_opts(Some(proxy)))
            .await
            .unwrap();
        let relay = client.relay("wss://relay.example.com").await.unwrap();
        assert_eq!(*relay.connection_mode(), ConnectionMode::Proxy(proxy));
    }

    #[tokio::test]
    async fn test_relay_opts_none_yields_direct() {
        let client = Client::new(Keys::generate());
        client
            .pool()
            .add_relay("wss://relay.example.com", relay_opts(None))
            .await
            .unwrap();
        let relay = client.relay("wss://relay.example.com").await.unwrap();
        assert_eq!(*relay.connection_mode(), ConnectionMode::Direct);
    }

    #[tokio::test]
    async fn test_switch_relays_reconnect_preserves_proxy() {
        // Guards the switch_relays re-add path: a signer-driven relay switch must
        // re-add relays through the proxy, never fall back to a direct connection.
        let proxy = loopback_proxy(9050).unwrap();
        let client = Client::new(Keys::generate());
        let relays = vec![
            "wss://relay-a.example.com".to_string(),
            "wss://relay-b.example.com".to_string(),
        ];
        let added = add_proxied_relays(&client, &relays, Some(proxy)).await;
        assert_eq!(added, relays);
        for url in &relays {
            let relay = client.relay(url).await.unwrap();
            assert_eq!(*relay.connection_mode(), ConnectionMode::Proxy(proxy));
        }
    }

    #[test]
    fn test_switch_relays_parse() {
        let null_response = r#"{"id":"abc","result":null}"#;
        let parsed: serde_json::Value = serde_json::from_str(null_response).unwrap();
        let result = parsed.get("result").unwrap();
        assert!(result.is_null());

        let null_string_response = r#"{"id":"abc","result":"null"}"#;
        let parsed: serde_json::Value = serde_json::from_str(null_string_response).unwrap();
        let result = parsed.get("result").unwrap();
        assert!(result.is_string() && result.as_str() == Some("null"));

        let array_response =
            r#"{"id":"abc","result":["wss://relay1.example.com","wss://relay2.example.com"]}"#;
        let parsed: serde_json::Value = serde_json::from_str(array_response).unwrap();
        let result = parsed.get("result").unwrap();
        assert!(result.is_array());
        let relays: Vec<String> = serde_json::from_value(result.clone()).unwrap();
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0], "wss://relay1.example.com");
        assert_eq!(relays[1], "wss://relay2.example.com");

        let string_array_response = r#"{"id":"abc","result":"[\"wss://relay1.example.com\",\"wss://relay2.example.com\"]"}"#;
        let parsed: serde_json::Value = serde_json::from_str(string_array_response).unwrap();
        let result = parsed.get("result").unwrap();
        assert!(result.is_string());
        let relays: Vec<String> = serde_json::from_str(result.as_str().unwrap()).unwrap();
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0], "wss://relay1.example.com");
    }
}
