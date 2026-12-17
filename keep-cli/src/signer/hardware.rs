// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use anyhow::{anyhow, Context, Result};
use frost_secp256k1_tr::keys::{KeyPackage, PublicKeyPackage, VerifyingShare};
use frost_secp256k1_tr::round1::SigningCommitments;
use frost_secp256k1_tr::round2::SignatureShare;
use frost_secp256k1_tr::{Identifier, SigningPackage, VerifyingKey};
use keep_core::frost::taproot::{spend_public_key_package, x_only, TaprootTweak};
use keep_core::frost::SharePackage;
use keep_core::frost_bip32::legacy_chaincode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The keep-esp32 device protocol this keep speaks: frost-core `KeyPackage`,
/// `SigningCommitments`, `SigningPackage` and `SignatureShare` on the wire.
pub const DEVICE_PROTOCOL_VERSION: u64 = 2;

/// How long the device keeps a signing session after `frost_commit`
/// (keep-esp32 `SESSION_TIMEOUT_MS`). Its nonces live only in RAM, so the
/// `frost_sign` for a commitment has to reach it within this.
pub const DEVICE_SESSION_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest line keep reads from the device. A protocol 2 `SigningPackage` for
/// every participant fits well inside it.
const MAX_LINE: usize = 64 * 1024;

/// Most bytes, firmware log lines included, keep reads waiting for one reply.
const MAX_RESPONSE_BYTES: usize = 4 * MAX_LINE;

/// Requests are serialized straight into a sized, zeroized buffer, so the
/// request line adds no unwiped copy of a secret parameter (the key package
/// hex, the export passphrase). frost-core's own `KeyPackage::serialize` may
/// still leave freed copies of the share bytes it allocates.
#[derive(Serialize)]
struct RpcRequest<'a, P> {
    id: u32,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a P>,
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    id: u32,
    #[serde(default)]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i32,
    message: String,
}

#[derive(Serialize)]
struct ImportParams<'a> {
    group: &'a str,
    key_package: &'a str,
    participants: u16,
}

#[derive(Serialize)]
struct ExportParams<'a> {
    group: &'a str,
    passphrase: &'a str,
}

#[derive(Serialize)]
struct GroupParams<'a> {
    group: &'a str,
}

const NO_PARAMS: Option<&serde_json::Value> = None;

struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The request as one JSON line, in a buffer sized exactly up front so it
/// never reallocates and leaves an unwiped copy behind.
fn request_line<P: Serialize>(
    id: u32,
    method: &str,
    params: Option<&P>,
) -> Result<Zeroizing<Vec<u8>>> {
    let request = RpcRequest { id, method, params };
    let mut len = ByteCount(0);
    serde_json::to_writer(&mut len, &request)?;
    let mut line = Zeroizing::new(Vec::with_capacity(len.0 + 1));
    let capacity = line.capacity();
    serde_json::to_writer(&mut *line, &request)?;
    line.push(b'\n');
    debug_assert_eq!(line.capacity(), capacity, "the request line reallocated");
    Ok(line)
}

/// A device string with its control characters removed, so a device cannot
/// drive the terminal it is printed to.
fn sanitize(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub struct HardwareSigner {
    port: Box<dyn Write + Send>,
    reader: Box<dyn BufRead + Send>,
    request_id: u32,
    protocol_version: Option<u64>,
    call_deadline: Duration,
}

/// What `ping` reports. Firmware before protocol 2 has no `protocol_version`
/// and is taken as protocol 1.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub version: String,
    pub protocol_version: u64,
}

/// Refuse a device that does not speak [`DEVICE_PROTOCOL_VERSION`].
pub fn require_protocol(version: u64) -> Result<()> {
    match version {
        DEVICE_PROTOCOL_VERSION => Ok(()),
        v if v < DEVICE_PROTOCOL_VERSION => Err(anyhow!(
            "the device speaks protocol {v} but keep needs protocol {DEVICE_PROTOCOL_VERSION}: \
             upgrade the device firmware to keep-esp32 v0.3.0 or later"
        )),
        v => Err(anyhow!(
            "the device speaks protocol {v}, newer than the protocol {DEVICE_PROTOCOL_VERSION} \
             this keep supports: upgrade keep"
        )),
    }
}

impl HardwareSigner {
    pub fn new(device: &str) -> Result<Self> {
        Self::with_timeout(device, Duration::from_secs(30))
    }

    /// Open a hardware signer with a custom serial read/write timeout.
    /// Used by the `frost hardware list` enumeration path so unresponsive
    /// devices fail fast (1-3s) instead of blocking the full ~30s default
    /// per candidate. A whole call is bounded by twice the timeout.
    pub fn with_timeout(device: &str, timeout: Duration) -> Result<Self> {
        let port = serialport::new(device, 115200)
            .timeout(timeout)
            .open()
            .with_context(|| format!("Failed to open serial port: {device}"))?;

        let reader_port = port
            .try_clone()
            .context("Failed to clone serial port for reading")?;
        Ok(Self::from_io(
            Box::new(port),
            Box::new(BufReader::new(reader_port)),
            timeout * 2,
        ))
    }

    fn from_io(
        port: Box<dyn Write + Send>,
        reader: Box<dyn BufRead + Send>,
        call_deadline: Duration,
    ) -> Self {
        Self {
            port,
            reader,
            request_id: 0,
            protocol_version: None,
            call_deadline,
        }
    }

    fn call<P: Serialize>(
        &mut self,
        method: &str,
        params: Option<&P>,
    ) -> Result<serde_json::Value> {
        let id = self
            .request_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("request ids exhausted: reconnect to the device"))?;
        self.request_id = id;

        let line = request_line(id, method, params)?;
        self.port.write_all(&line)?;
        self.port.flush()?;
        drop(line);

        let deadline = Instant::now() + self.call_deadline;
        let mut budget = MAX_RESPONSE_BYTES;
        loop {
            let line = self.read_line(deadline, &mut budget)?;
            // Firmware log lines and anything else that is not a reply are
            // skipped; the byte budget and the deadline bound how many.
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(&line) else {
                continue;
            };
            if value.get("id").is_none() {
                continue;
            }
            let response: RpcResponse =
                serde_json::from_value(value).context("Failed to parse hardware response")?;
            if response.id < id {
                // The late reply to an earlier call that gave up on it.
                continue;
            }
            if response.id != id {
                return Err(anyhow!(
                    "Mismatched response id: expected {id} got {}",
                    response.id
                ));
            }
            if let Some(err) = response.error {
                return Err(anyhow!(
                    "Hardware error {}: {}",
                    err.code,
                    sanitize(&err.message)
                ));
            }
            return response
                .result
                .ok_or_else(|| anyhow!("No result in response"));
        }
    }

    /// One line from the device, at most [`MAX_LINE`] bytes, read before
    /// `deadline` and charged against `budget`.
    fn read_line(&mut self, deadline: Instant, budget: &mut usize) -> Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            if Instant::now() > deadline {
                return Err(anyhow!("the device did not reply in time"));
            }
            let (n, done) = {
                let available = match self.reader.fill_buf() {
                    Ok(available) => available,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                if available.is_empty() {
                    return Err(anyhow!("the device closed the connection"));
                }
                let (n, done) = match available.iter().position(|b| *b == b'\n') {
                    Some(end) => (end + 1, true),
                    None => (available.len(), false),
                };
                if line.len() + n > MAX_LINE {
                    return Err(anyhow!(
                        "the device sent a line longer than {MAX_LINE} bytes"
                    ));
                }
                if n > *budget {
                    return Err(anyhow!(
                        "the device sent more than {MAX_RESPONSE_BYTES} bytes without a reply"
                    ));
                }
                line.extend_from_slice(&available[..n]);
                (n, done)
            };
            self.reader.consume(n);
            *budget -= n;
            if done {
                return Ok(line);
            }
        }
    }

    pub fn ping(&mut self) -> Result<DeviceInfo> {
        let result = self.call("ping", NO_PARAMS)?;
        let result = result
            .as_object()
            .ok_or_else(|| anyhow!("the device's ping reply is not an object"))?;
        let version = result
            .get("version")
            .and_then(|v| v.as_str())
            .map(sanitize)
            .unwrap_or_else(|| "unknown".to_string());
        let protocol_version = match result.get("protocol_version") {
            None => 1,
            Some(v) => v.as_u64().ok_or_else(|| {
                anyhow!(
                    "device reported an invalid protocol_version: {}",
                    sanitize(&v.to_string())
                )
            })?,
        };
        self.protocol_version = Some(protocol_version);
        Ok(DeviceInfo {
            version,
            protocol_version,
        })
    }

    /// Ping once per connection and refuse a device on another protocol, so no
    /// share, commitment or signing package is exchanged with it.
    fn ensure_protocol(&mut self) -> Result<()> {
        let version = self.device_protocol()?;
        require_protocol(version)
    }

    fn device_protocol(&mut self) -> Result<u64> {
        match self.protocol_version {
            Some(v) => Ok(v),
            None => Ok(self.ping()?.protocol_version),
        }
    }

    pub fn list_shares(&mut self) -> Result<Vec<String>> {
        self.ensure_protocol()?;
        let result = self.call("list_shares", NO_PARAMS)?;
        let shares = result["shares"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(sanitize))
                    .collect()
            })
            .unwrap_or_default();
        Ok(shares)
    }

    /// Store `key_package` on the device under `group`. The device's report of
    /// what it stored is returned for [`PinnedShare::check_import`].
    pub fn import_share(
        &mut self,
        group: &str,
        key_package: &KeyPackage,
        participants: u16,
    ) -> Result<ImportedShare> {
        self.ensure_protocol()?;
        let key_package = Zeroizing::new(
            key_package
                .serialize()
                .map_err(|e| anyhow!("serialize key package: {e}"))?,
        );
        let mut key_package_hex = Zeroizing::new(vec![0u8; key_package.len() * 2]);
        hex::encode_to_slice(&*key_package, &mut key_package_hex)
            .map_err(|e| anyhow!("encode key package: {e}"))?;
        let params = ImportParams {
            group,
            key_package: std::str::from_utf8(&key_package_hex)
                .map_err(|e| anyhow!("encode key package: {e}"))?,
            participants,
        };
        let result = self.call("import_share", Some(&params))?;
        Ok(ImportedShare {
            index: u16_field(&result, "index")?,
            threshold: u16_field(&result, "threshold")?,
            participants: u16_field(&result, "participants")?,
            group_key: VerifyingKey::deserialize(&hex_field(&result, "pubkey")?)
                .map_err(|e| anyhow!("invalid pubkey from hardware: {e}"))?,
            verifying_share: VerifyingShare::deserialize(&hex_field(&result, "verifying_share")?)
                .map_err(|e| anyhow!("invalid verifying_share from hardware: {e}"))?,
        })
    }

    pub fn delete_share(&mut self, group: &str) -> Result<()> {
        self.ensure_protocol()?;
        self.call("delete_share", Some(&GroupParams { group }))?;
        Ok(())
    }

    /// Export the device's share encrypted under `passphrase`. Unlike the other
    /// calls this also runs on older protocol firmware, so a share can be taken
    /// off a v0.2.x device before its firmware is upgraded; it sends no key
    /// material to the device. A newer protocol is still refused.
    pub fn export_share(&mut self, group: &str, passphrase: &str) -> Result<ExportedShare> {
        let version = self.device_protocol()?;
        if version > DEVICE_PROTOCOL_VERSION {
            require_protocol(version)?;
        }
        let result = self.call("export_share", Some(&ExportParams { group, passphrase }))?;
        let version: u8 = result["version"]
            .as_u64()
            .ok_or_else(|| anyhow!("Missing version"))?
            .try_into()
            .map_err(|_| anyhow!("version out of range"))?;
        let group_name = sanitize(
            result["group"]
                .as_str()
                .ok_or_else(|| anyhow!("Missing group"))?,
        );
        let share_index: u16 = result["share_index"]
            .as_u64()
            .ok_or_else(|| anyhow!("Missing share_index"))?
            .try_into()
            .map_err(|_| anyhow!("share_index out of range"))?;
        let threshold: u16 = result["threshold"]
            .as_u64()
            .ok_or_else(|| anyhow!("Missing threshold"))?
            .try_into()
            .map_err(|_| anyhow!("threshold out of range"))?;
        let participants: u16 = result["participants"]
            .as_u64()
            .ok_or_else(|| anyhow!("Missing participants"))?
            .try_into()
            .map_err(|_| anyhow!("participants out of range"))?;
        let group_pubkey = result["group_pubkey"]
            .as_str()
            .ok_or_else(|| anyhow!("Missing group_pubkey"))?
            .to_string();
        let encrypted_share = result["encrypted_share"]
            .as_str()
            .ok_or_else(|| anyhow!("Missing encrypted_share"))?
            .to_string();
        let nonce = result["nonce"]
            .as_str()
            .ok_or_else(|| anyhow!("Missing nonce"))?
            .to_string();
        let salt = result["salt"]
            .as_str()
            .ok_or_else(|| anyhow!("Missing salt"))?
            .to_string();
        let checksum = result["checksum"]
            .as_str()
            .ok_or_else(|| anyhow!("Missing checksum"))?
            .to_string();
        Ok(ExportedShare {
            version,
            group: group_name,
            share_index,
            threshold,
            participants,
            group_pubkey,
            encrypted_share,
            nonce,
            salt,
            checksum,
        })
    }

    /// Round 1: the device's commitment for `message`, signed under `spend`.
    pub fn frost_commit(
        &mut self,
        group: &str,
        session_id: &[u8; 32],
        message: &[u8; 32],
        spend: &SpendKey,
    ) -> Result<SigningCommitments> {
        self.ensure_protocol()?;
        let mut params = serde_json::json!({
            "group": group,
            "session_id": hex::encode(session_id),
            "message": hex::encode(message),
        });
        if !spend.path.is_empty() {
            params["derivation_path"] = serde_json::json!(spend.path);
        }
        if let Some(tweak) = spend.taproot {
            params["taproot_tweak"] = match tweak.merkle_root {
                Some(root) => serde_json::json!({ "merkle_root": hex::encode(root) }),
                None => serde_json::json!({}),
            };
        }
        let result = self.call("frost_commit", Some(&params))?;
        SigningCommitments::deserialize(&hex_field(&result, "commitment")?)
            .map_err(|e| anyhow!("invalid commitment from hardware: {e}"))
    }

    /// Round 2: the device's signature share for `package`. The share is not
    /// verified here; see [`PinnedShare::verify`].
    pub fn frost_sign(
        &mut self,
        group: &str,
        session_id: &[u8; 32],
        package: &SigningPackage,
    ) -> Result<SignatureShare> {
        self.ensure_protocol()?;
        let package = package
            .serialize()
            .map_err(|e| anyhow!("serialize signing package: {e}"))?;
        let params = serde_json::json!({
            "group": group,
            "session_id": hex::encode(session_id),
            "signing_package": hex::encode(package),
        });
        let result = self.call("frost_sign", Some(&params))?;
        SignatureShare::deserialize(&hex_field(&result, "signature_share")?)
            .map_err(|e| anyhow!("invalid signature_share from hardware: {e}"))
    }
}

fn hex_field(result: &serde_json::Value, key: &str) -> Result<Vec<u8>> {
    let value = result[key]
        .as_str()
        .ok_or_else(|| anyhow!("Missing {key} in response"))?;
    hex::decode(value).with_context(|| format!("Invalid {key} hex from hardware"))
}

fn u16_field(result: &serde_json::Value, key: &str) -> Result<u16> {
    let value = result[key]
        .as_u64()
        .ok_or_else(|| anyhow!("Missing {key} in response"))?;
    value
        .try_into()
        .map_err(|_| anyhow!("{key} out of range: {value}"))
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportedShare {
    pub version: u8,
    pub group: String,
    pub share_index: u16,
    pub threshold: u16,
    pub participants: u16,
    pub group_pubkey: String,
    pub encrypted_share: String,
    pub nonce: String,
    pub salt: String,
    pub checksum: String,
}

/// What the device says it stored at `import_share`.
#[derive(Debug, Clone)]
pub struct ImportedShare {
    pub index: u16,
    pub threshold: u16,
    pub participants: u16,
    pub group_key: VerifyingKey,
    pub verifying_share: VerifyingShare,
}

/// The key a round is signed under: the BIP-32 child at `path` below the group
/// key (keep's deterministic chain code, as the device derives it) and, for a
/// key-path spend, the BIP-341 TapTweak on top. Fixed at `frost_commit`.
#[derive(Debug, Clone, Default)]
pub struct SpendKey {
    pub path: Vec<u32>,
    pub taproot: Option<TaprootTweak>,
}

/// The device's share as keep holds it: identifier, verifying share and group
/// key come from keep's own key package, never from the device.
#[derive(Debug, Clone)]
pub struct PinnedShare {
    index: u16,
    identifier: Identifier,
    verifying_share: VerifyingShare,
    verifying_key: VerifyingKey,
    threshold: u16,
    participants: u16,
    wallet_chaincode: Option<[u8; 32]>,
}

impl PinnedShare {
    pub fn from_share(share: &SharePackage) -> Result<Self> {
        let key_package = share.key_package()?;
        let index = share.metadata.identifier;
        let identifier =
            Identifier::try_from(index).map_err(|e| anyhow!("invalid share index {index}: {e}"))?;
        if identifier != *key_package.identifier() {
            return Err(anyhow!(
                "share {index} holds the key package of another identifier"
            ));
        }
        let threshold = *key_package.min_signers();
        let participants = share.metadata.total_shares;
        debug_assert!(index != 0, "a FROST identifier is never 0");
        debug_assert!(
            threshold <= participants,
            "a vault share has threshold {threshold} above its {participants} participants"
        );
        Ok(Self {
            index,
            identifier,
            verifying_share: *key_package.verifying_share(),
            verifying_key: *key_package.verifying_key(),
            threshold,
            participants,
            wallet_chaincode: share.metadata.wallet_chaincode,
        })
    }

    pub fn index(&self) -> u16 {
        self.index
    }

    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    pub fn participants(&self) -> u16 {
        self.participants
    }

    /// The key to sign under at `path` with an optional TapTweak. The device
    /// derives children with keep's legacy chain code only, so a derived key
    /// is refused for a group whose wallet uses another one. A TapTweak of the
    /// group key itself does not use the chain code and is allowed.
    pub fn spend_key(&self, path: Vec<u32>, taproot: Option<TaprootTweak>) -> Result<SpendKey> {
        let spend = SpendKey { path, taproot };
        self.check_spend(&spend)?;
        Ok(spend)
    }

    fn check_spend(&self, spend: &SpendKey) -> Result<()> {
        if spend.path.is_empty() {
            return Ok(());
        }
        let group = x_only(&self.verifying_key)?;
        match self.wallet_chaincode {
            Some(chaincode) if chaincode != legacy_chaincode(&group) => Err(anyhow!(
                "share {}'s wallet uses its own chain code, which the device does not \
                 derive with, so keep refuses a derived key for it. A group whose hardware \
                 signer signs derived keys needs to be created with --legacy-chaincode until \
                 the device firmware stores a chaincode",
                self.index
            )),
            _ => Ok(()),
        }
    }

    /// Fail unless the device reports exactly the share keep sent it.
    pub fn check_import(&self, imported: &ImportedShare) -> Result<()> {
        let mut mismatched = Vec::new();
        if imported.index != self.index {
            mismatched.push("index");
        }
        if imported.threshold != self.threshold {
            mismatched.push("threshold");
        }
        if imported.participants != self.participants {
            mismatched.push("participants");
        }
        if imported.group_key != self.verifying_key {
            mismatched.push("group key");
        }
        if imported.verifying_share != self.verifying_share {
            mismatched.push("verifying share");
        }
        if mismatched.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(
                "the device reported a different {} than the share keep sent; do not sign \
                 with it, and delete the share from the device",
                mismatched.join(", ")
            ))
        }
    }

    /// Check a device signature share for `package` against the pinned
    /// verifying share, tweaked to `spend` exactly as the device signed.
    pub fn verify(
        &self,
        spend: &SpendKey,
        package: &SigningPackage,
        share: &SignatureShare,
    ) -> Result<()> {
        self.check_spend(spend)?;
        let pubkeys = PublicKeyPackage::new(
            BTreeMap::from([(self.identifier, self.verifying_share)]),
            self.verifying_key,
            Some(self.threshold),
        );
        let group = x_only(&self.verifying_key)?;
        let pubkeys = spend_public_key_package(
            &pubkeys,
            &group,
            &legacy_chaincode(&group),
            &spend.path,
            spend.taproot,
        )?;
        let verifying_share = pubkeys
            .verifying_shares()
            .get(&self.identifier)
            .ok_or_else(|| anyhow!("pinned verifying share missing after tweak"))?;
        frost_core::verify_signature_share(
            self.identifier,
            verifying_share,
            share,
            package,
            pubkeys.verifying_key(),
        )
        .map_err(|e| {
            anyhow!(
                "the device's signature share does not verify against keep's share {}: {e}",
                self.index
            )
        })
    }
}

/// An in-process keep-esp32 speaking device protocol 2, for tests here and in
/// the commands that drive a device.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use frost_secp256k1_tr::round1::SigningNonces;
    use keep_core::frost::taproot::spend_key_package;
    use keep_core::frost::{ThresholdConfig, TrustedDealer};
    use std::collections::{HashMap, VecDeque};
    use std::io::Read;
    use std::sync::{Arc, Mutex};

    /// A keep-esp32 speaking device protocol 2 over JSON lines, signing with
    /// frost-secp256k1-tr as the firmware does. Like the firmware, it binds
    /// each session to the message given at `frost_commit`.
    #[derive(Default)]
    pub(crate) struct MockDevice {
        pub(crate) protocol_version: Option<u64>,
        pub(crate) key_package: Option<KeyPackage>,
        pub(crate) participants: u16,
        pub(crate) sessions: HashMap<String, (SigningNonces, KeyPackage, [u8; 32])>,
        pub(crate) report_other_verifying_share: Option<VerifyingShare>,
        pub(crate) tamper_share: bool,
        pub(crate) requests: Vec<serde_json::Value>,
    }

    impl MockDevice {
        pub(crate) fn protocol(version: Option<u64>) -> Self {
            Self {
                protocol_version: version,
                ..Self::default()
            }
        }

        fn handle(
            &mut self,
            method: &str,
            params: &serde_json::Value,
        ) -> Result<serde_json::Value> {
            match method {
                "ping" => {
                    let mut result = serde_json::json!({"pong": true, "version": "0.3.0"});
                    if let Some(v) = self.protocol_version {
                        result["protocol_version"] = serde_json::json!(v);
                    }
                    Ok(result)
                }
                "export_share" => Ok(serde_json::json!({
                    "version": 1,
                    "group": params["group"],
                    "share_index": 1,
                    "threshold": 2,
                    "participants": 3,
                    "group_pubkey": "02",
                    "encrypted_share": "00",
                    "nonce": "00",
                    "salt": "00",
                    "checksum": "00",
                })),
                "import_share" => {
                    if params.get("share").is_some() {
                        return Err(anyhow!("share is not accepted, send key_package"));
                    }
                    let kp = KeyPackage::deserialize(&hex::decode(
                        params["key_package"]
                            .as_str()
                            .ok_or_else(|| anyhow!("missing key_package"))?,
                    )?)
                    .map_err(|e| anyhow!("{e}"))?;
                    self.participants = params["participants"]
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(|| anyhow!("invalid participants"))?;
                    let vs = self
                        .report_other_verifying_share
                        .unwrap_or(*kp.verifying_share());
                    let result = serde_json::json!({
                        "ok": true,
                        "index": u16::from_be_bytes(kp.identifier().serialize()[30..32].try_into().unwrap()),
                        "threshold": kp.min_signers(),
                        "participants": self.participants,
                        "pubkey": hex::encode(kp.verifying_key().serialize().unwrap()),
                        "verifying_share": hex::encode(vs.serialize().unwrap()),
                    });
                    self.key_package = Some(kp);
                    Ok(result)
                }
                "frost_commit" => {
                    let kp = self
                        .key_package
                        .clone()
                        .ok_or_else(|| anyhow!("no share"))?;
                    let message: [u8; 32] = hex::decode(params["message"].as_str().unwrap())?
                        .try_into()
                        .map_err(|_| anyhow!("message must be 32 bytes"))?;
                    let path: Vec<u32> = params
                        .get("derivation_path")
                        .map(|p| serde_json::from_value(p.clone()).unwrap())
                        .unwrap_or_default();
                    let taproot = params.get("taproot_tweak").map(|t| {
                        TaprootTweak::new(t.get("merkle_root").map(|r| {
                            hex::decode(r.as_str().unwrap())
                                .unwrap()
                                .try_into()
                                .unwrap()
                        }))
                    });
                    let group = x_only(kp.verifying_key()).unwrap();
                    let spend =
                        spend_key_package(&kp, &group, &legacy_chaincode(&group), &path, taproot)
                            .unwrap();
                    let (nonces, commitments) =
                        keep_core::frost::commit_checked(kp.signing_share()).unwrap();
                    self.sessions.insert(
                        params["session_id"].as_str().unwrap().to_string(),
                        (nonces, spend, message),
                    );
                    Ok(serde_json::json!({
                        "commitment": hex::encode(commitments.serialize().unwrap()),
                        "index": 1,
                    }))
                }
                "frost_sign" => {
                    let (nonces, kp, message) = self
                        .sessions
                        .remove(params["session_id"].as_str().unwrap())
                        .ok_or_else(|| anyhow!("unknown session"))?;
                    let package = SigningPackage::deserialize(&hex::decode(
                        params["signing_package"].as_str().unwrap(),
                    )?)
                    .map_err(|e| anyhow!("{e}"))?;
                    if package.message().as_slice() != message {
                        return Err(anyhow!("signing package message differs from the commit"));
                    }
                    let share = frost_secp256k1_tr::round2::sign(&package, &nonces, &kp)
                        .map_err(|e| anyhow!("{e}"))?;
                    let mut bytes = share.serialize();
                    if self.tamper_share {
                        bytes[31] ^= 1;
                    }
                    Ok(serde_json::json!({
                        "signature_share": hex::encode(bytes),
                        "index": 1,
                    }))
                }
                other => Err(anyhow!("unknown method {other}")),
            }
        }
    }

    struct Wire {
        device: Arc<Mutex<MockDevice>>,
        responses: Arc<Mutex<VecDeque<u8>>>,
        line: Vec<u8>,
    }

    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.line.extend_from_slice(buf);
            while let Some(end) = self.line.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.line.drain(..=end).collect();
                let request: serde_json::Value = serde_json::from_slice(&line).unwrap();
                let mut device = self.device.lock().unwrap();
                device.requests.push(request.clone());
                let params = request.get("params").cloned().unwrap_or_default();
                let response = match device.handle(request["method"].as_str().unwrap(), &params) {
                    Ok(result) => serde_json::json!({"id": request["id"], "result": result}),
                    Err(e) => serde_json::json!({
                        "id": request["id"],
                        "error": {"code": -1, "message": e.to_string()},
                    }),
                };
                let mut responses = self.responses.lock().unwrap();
                responses.extend(b"log line from firmware\n");
                responses.extend(format!("{response}\n").into_bytes());
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct WireReader(Arc<Mutex<VecDeque<u8>>>);

    impl Read for WireReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut queue = self.0.lock().unwrap();
            let n = buf.len().min(queue.len());
            for (slot, byte) in buf.iter_mut().zip(queue.drain(..n)) {
                *slot = byte;
            }
            Ok(n)
        }
    }

    pub(crate) fn connect(device: MockDevice) -> (HardwareSigner, Arc<Mutex<MockDevice>>) {
        let device = Arc::new(Mutex::new(device));
        let responses = Arc::new(Mutex::new(VecDeque::new()));
        let signer = HardwareSigner::from_io(
            Box::new(Wire {
                device: device.clone(),
                responses: responses.clone(),
                line: Vec::new(),
            }),
            Box::new(BufReader::new(WireReader(responses))),
            Duration::from_secs(5),
        );
        (signer, device)
    }

    /// A signer whose device answers with exactly `replies`, whatever is sent.
    pub(crate) fn scripted(replies: &[u8], deadline: Duration) -> HardwareSigner {
        HardwareSigner::from_io(
            Box::new(std::io::sink()),
            Box::new(BufReader::new(std::io::Cursor::new(replies.to_vec()))),
            deadline,
        )
    }

    /// A dealer-split 2-of-3 group whose group key has the given y parity.
    pub(crate) fn group(odd: bool) -> Vec<SharePackage> {
        loop {
            let (shares, pubkeys) = TrustedDealer::new(ThresholdConfig::two_of_three())
                .with_wallet_chaincode(keep_core::frost::WalletChaincode::Legacy)
                .generate("hw")
                .unwrap();
            if (pubkeys.verifying_key().serialize().unwrap()[0] == 0x03) == odd {
                return shares;
            }
        }
    }

    pub(crate) fn imported(
        shares: &[SharePackage],
    ) -> (HardwareSigner, Arc<Mutex<MockDevice>>, PinnedShare) {
        let (mut signer, device) = connect(MockDevice::protocol(Some(2)));
        let pinned = PinnedShare::from_share(&shares[0]).unwrap();
        let report = signer
            .import_share("g", &shares[0].key_package().unwrap(), 3)
            .unwrap();
        pinned.check_import(&report).unwrap();
        (signer, device, pinned)
    }

    /// `commitments` serialized with its hiding point's x coordinate replaced
    /// by one that is not on the curve.
    pub(crate) fn invalid_commitment(commitments: &SigningCommitments) -> Vec<u8> {
        let mut bytes = commitments.serialize().unwrap();
        let hiding = commitments.hiding().serialize().unwrap();
        let at = bytes
            .windows(hiding.len())
            .position(|w| w == hiding.as_slice())
            .unwrap();
        // secp256k1 has no point with x = 0: 7 is not a square mod p.
        bytes[at + 1..at + hiding.len()].fill(0);
        bytes
    }

    /// Share 2 of `shares`, signing in software under `spend`.
    pub(crate) struct SoftwarePeer {
        pub(crate) key_package: KeyPackage,
        pub(crate) nonces: SigningNonces,
        pub(crate) commitments: SigningCommitments,
    }

    pub(crate) fn software_peer(shares: &[SharePackage], spend: &SpendKey) -> SoftwarePeer {
        let peer = shares[1].key_package().unwrap();
        let group = x_only(peer.verifying_key()).unwrap();
        let key_package = spend_key_package(
            &peer,
            &group,
            &legacy_chaincode(&group),
            &spend.path,
            spend.taproot,
        )
        .unwrap();
        let (nonces, commitments) =
            keep_core::frost::commit_checked(key_package.signing_share()).unwrap();
        SoftwarePeer {
            key_package,
            nonces,
            commitments,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::sync::{Arc, Mutex};

    /// One round with the device as signer 1 and share 2 signing in software.
    /// Returns the package, the device's share, and the aggregate signature
    /// over both if the device's share is good.
    fn round(
        signer: &mut HardwareSigner,
        shares: &[SharePackage],
        spend: &SpendKey,
    ) -> (
        SigningPackage,
        SignatureShare,
        Result<frost_secp256k1_tr::Signature>,
    ) {
        let message = [7u8; 32];
        let session = [9u8; 32];
        let device_commitments = signer.frost_commit("g", &session, &message, spend).unwrap();
        let peer = software_peer(shares, spend);
        let package = SigningPackage::new(
            BTreeMap::from([
                (
                    *shares[0].key_package().unwrap().identifier(),
                    device_commitments,
                ),
                (*peer.key_package.identifier(), peer.commitments),
            ]),
            &message,
        );
        let device_share = signer.frost_sign("g", &session, &package).unwrap();
        let peer_share =
            frost_secp256k1_tr::round2::sign(&package, &peer.nonces, &peer.key_package).unwrap();
        let group = x_only(shares[0].key_package().unwrap().verifying_key()).unwrap();
        let pubkeys = spend_public_key_package(
            &shares[0].pubkey_package().unwrap(),
            &group,
            &legacy_chaincode(&group),
            &spend.path,
            spend.taproot,
        )
        .unwrap();
        let signature = frost_secp256k1_tr::aggregate(
            &package,
            &BTreeMap::from([
                (*shares[0].key_package().unwrap().identifier(), device_share),
                (*peer.key_package.identifier(), peer_share),
            ]),
            &pubkeys,
        )
        .map_err(|e| anyhow!("{e}"));
        (package, device_share, signature)
    }

    fn methods(device: &Arc<Mutex<MockDevice>>) -> Vec<String> {
        device
            .lock()
            .unwrap()
            .requests
            .iter()
            .map(|r| r["method"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn protocol_gate() {
        assert!(require_protocol(2).is_ok());
        for old in [0, 1] {
            let e = require_protocol(old).unwrap_err().to_string();
            assert!(e.contains("upgrade the device firmware"), "{e}");
            assert!(e.contains("v0.3.0"), "{e}");
        }
        let e = require_protocol(3).unwrap_err().to_string();
        assert!(e.contains("upgrade keep"), "{e}");
    }

    #[test]
    fn old_or_newer_device_is_refused_before_any_share_moves() {
        let shares = group(false);
        let kp = shares[0].key_package().unwrap();
        for (version, expect) in [
            (None, "upgrade the device firmware"),
            (Some(1), "upgrade the device firmware"),
            (Some(3), "upgrade keep"),
        ] {
            let (mut signer, device) = connect(MockDevice::protocol(version));
            let e = signer.import_share("g", &kp, 3).unwrap_err().to_string();
            assert!(e.contains(expect), "{version:?}: {e}");
            let e = signer
                .frost_commit("g", &[1; 32], &[2; 32], &SpendKey::default())
                .unwrap_err()
                .to_string();
            assert!(e.contains(expect), "{version:?}: {e}");
            assert_eq!(
                methods(&device),
                ["ping"],
                "only the ping reaches an unsupported device"
            );
        }
    }

    #[test]
    fn every_rpc_but_ping_and_export_is_gated() {
        for version in [None, Some(1), Some(3)] {
            let (mut signer, device) = connect(MockDevice::protocol(version));
            assert!(signer.list_shares().is_err());
            assert!(signer.delete_share("g").is_err());
            assert!(signer
                .frost_sign(
                    "g",
                    &[1; 32],
                    &SigningPackage::new(BTreeMap::new(), &[2; 32])
                )
                .is_err());
            assert_eq!(
                methods(&device),
                ["ping"],
                "{version:?}: no share or package reaches an unsupported device"
            );
        }
    }

    #[test]
    fn export_runs_on_older_firmware_but_not_a_newer_protocol() {
        for version in [None, Some(1), Some(2)] {
            let (mut signer, device) = connect(MockDevice::protocol(version));
            let exported = signer.export_share("g", "passphrase").unwrap();
            assert_eq!(exported.share_index, 1, "{version:?}");
            assert_eq!(methods(&device), ["ping", "export_share"], "{version:?}");
        }
        let (mut signer, device) = connect(MockDevice::protocol(Some(3)));
        let e = signer
            .export_share("g", "passphrase")
            .unwrap_err()
            .to_string();
        assert!(e.contains("upgrade keep"), "{e}");
        assert_eq!(methods(&device), ["ping"]);
    }

    #[test]
    fn ping_reads_protocol_version() {
        let (mut signer, _) = connect(MockDevice::protocol(Some(2)));
        let info = signer.ping().unwrap();
        assert_eq!(info.version, "0.3.0");
        assert_eq!(info.protocol_version, 2);
        let (mut signer, _) = connect(MockDevice::protocol(None));
        assert_eq!(signer.ping().unwrap().protocol_version, 1);
    }

    #[test]
    fn malformed_protocol_versions_are_refused() {
        for result in [
            r#"{"version":"0.3.0","protocol_version":"2"}"#,
            r#"{"version":"0.3.0","protocol_version":-1}"#,
            r#"{"version":"0.3.0","protocol_version":null}"#,
            r#"{"version":"0.3.0","protocol_version":2.5}"#,
        ] {
            let reply = format!("{{\"id\":1,\"result\":{result}}}\n");
            let e = scripted(reply.as_bytes(), Duration::from_secs(5))
                .ping()
                .unwrap_err()
                .to_string();
            assert!(e.contains("invalid protocol_version"), "{result}: {e}");
        }

        let e = scripted(b"{\"id\":1,\"result\":2}\n", Duration::from_secs(5))
            .ping()
            .unwrap_err()
            .to_string();
        assert!(e.contains("not an object"), "{e}");

        let reply = format!(
            "{{\"id\":1,\"result\":{{\"protocol_version\":{}}}}}\n",
            u64::MAX
        );
        let mut signer = scripted(reply.as_bytes(), Duration::from_secs(5));
        assert_eq!(signer.ping().unwrap().protocol_version, u64::MAX);
        let e = signer.ensure_protocol().unwrap_err().to_string();
        assert!(e.contains("upgrade keep"), "{e}");
    }

    #[test]
    fn device_strings_lose_control_characters() {
        let replies = concat!(
            r#"{"id":1,"result":{"version":"0.3.0\u001b[2J\u0007","protocol_version":2}}"#,
            "\n",
            r#"{"id":2,"result":{"shares":["npub1\u001b]0;owned\u0007abc"]}}"#,
            "\n",
            r#"{"id":3,"error":{"code":-5,"message":"bad\u001b[31m\r\nthing"}}"#,
            "\n",
        );
        let mut signer = scripted(replies.as_bytes(), Duration::from_secs(5));
        assert_eq!(signer.ping().unwrap().version, "0.3.0[2J");
        assert_eq!(signer.list_shares().unwrap(), ["npub1]0;ownedabc"]);
        let e = signer.delete_share("g").unwrap_err().to_string();
        assert_eq!(e, "Hardware error -5: bad[31mthing");
    }

    #[test]
    fn many_log_lines_before_the_reply_are_skipped() {
        let mut replies = String::new();
        for i in 0..50 {
            replies.push_str(&format!("I (123) frost: log line {i}\n"));
        }
        replies.push_str("{not json at all\n");
        replies.push_str(r#"{"id":1,"result":{"version":"0.3.0","protocol_version":2}}"#);
        replies.push('\n');
        let info = scripted(replies.as_bytes(), Duration::from_secs(5))
            .ping()
            .unwrap();
        assert_eq!(info.protocol_version, 2);
    }

    #[test]
    fn endless_log_lines_are_bounded() {
        let line = "I (123) frost: chatter\n";
        let replies = line.repeat(MAX_RESPONSE_BYTES / line.len() + 2);
        let e = scripted(replies.as_bytes(), Duration::from_secs(5))
            .ping()
            .unwrap_err()
            .to_string();
        assert!(e.contains("without a reply"), "{e}");
    }

    #[test]
    fn an_oversized_line_is_refused() {
        let mut replies = vec![b'a'; MAX_LINE + 1];
        replies.push(b'\n');
        let e = scripted(&replies, Duration::from_secs(5))
            .ping()
            .unwrap_err()
            .to_string();
        assert!(e.contains("longer than"), "{e}");

        let reply = format!(
            "{{\"id\":1,\"result\":{{\"version\":\"{}\"}}}}\n",
            "v".repeat(MAX_LINE)
        );
        let e = scripted(reply.as_bytes(), Duration::from_secs(5))
            .ping()
            .unwrap_err()
            .to_string();
        assert!(e.contains("longer than"), "{e}");
    }

    #[test]
    fn a_trickling_device_hits_the_deadline() {
        struct Trickle;
        impl std::io::Read for Trickle {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(5));
                buf[0] = b'x';
                Ok(1)
            }
        }
        let mut signer = HardwareSigner::from_io(
            Box::new(std::io::sink()),
            Box::new(BufReader::with_capacity(1, Trickle)),
            Duration::from_millis(100),
        );
        let e = signer.ping().unwrap_err().to_string();
        assert!(e.contains("did not reply in time"), "{e}");
    }

    #[test]
    fn a_late_reply_does_not_desync_later_calls() {
        let replies = concat!(
            "{\"id\":1,\"result\":{\"version\":\"0.3.0\",\"protocol_version\":2}}\n",
            "{\"id\":1,\"result\":{\"version\":\"stale\",\"protocol_version\":2}}\n",
            "{\"id\":2,\"result\":{\"version\":\"fresh\",\"protocol_version\":2}}\n",
            "{\"id\":7,\"result\":{\"version\":\"future\",\"protocol_version\":2}}\n",
        );
        let mut signer = scripted(replies.as_bytes(), Duration::from_secs(5));
        assert_eq!(signer.ping().unwrap().version, "0.3.0");
        assert_eq!(signer.ping().unwrap().version, "fresh");
        let e = signer.ping().unwrap_err().to_string();
        assert!(e.contains("expected 3 got 7"), "{e}");
    }

    #[test]
    fn request_ids_do_not_wrap() {
        let mut signer = scripted(b"", Duration::from_secs(5));
        signer.request_id = u32::MAX;
        let e = signer.ping().unwrap_err().to_string();
        assert!(e.contains("request ids exhausted"), "{e}");
    }

    #[test]
    fn an_invalid_commitment_point_is_refused() {
        let ping = "{\"id\":1,\"result\":{\"version\":\"0.3.0\",\"protocol_version\":2}}\n";
        let shares = group(false);
        let commitment =
            invalid_commitment(&software_peer(&shares, &SpendKey::default()).commitments);
        let replies = format!(
            "{ping}{{\"id\":2,\"result\":{{\"commitment\":\"{}\"}}}}\n",
            hex::encode(&commitment)
        );
        let e = scripted(replies.as_bytes(), Duration::from_secs(5))
            .frost_commit("g", &[1; 32], &[2; 32], &SpendKey::default())
            .unwrap_err()
            .to_string();
        assert!(e.contains("invalid commitment from hardware"), "{e}");
    }

    #[test]
    fn import_sends_the_key_package() {
        let shares = group(true);
        let (_, device, pinned) = imported(&shares);
        let device = device.lock().unwrap();
        let request = device
            .requests
            .iter()
            .find(|r| r["method"] == "import_share")
            .unwrap();
        assert!(request["params"].get("share").is_none());
        assert_eq!(request["params"]["participants"], 3);
        let sent = hex::decode(request["params"]["key_package"].as_str().unwrap()).unwrap();
        assert_eq!(
            sent,
            shares[0].key_package().unwrap().serialize().unwrap(),
            "the key package is sent in keep's own serialization"
        );
        assert_eq!(pinned.index(), 1);
        assert_eq!(pinned.threshold(), 2);
        assert_eq!(pinned.participants(), 3);
    }

    #[test]
    fn request_lines_are_exact_json() {
        let line = request_line(
            4,
            "import_share",
            Some(&ImportParams {
                group: "g\"\n\u{1b}",
                key_package: "00ff",
                participants: 3,
            }),
        )
        .unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["id"], 4);
        assert_eq!(value["params"]["group"], "g\"\n\u{1b}");
        assert_eq!(value["params"]["key_package"], "00ff");
        let line = request_line(5, "ping", NO_PARAMS).unwrap();
        assert_eq!(&line[..], b"{\"id\":5,\"method\":\"ping\"}\n");
    }

    #[test]
    fn import_mismatch_is_refused() {
        let shares = group(false);
        let pinned = PinnedShare::from_share(&shares[0]).unwrap();
        let other = *shares[1].key_package().unwrap().verifying_share();
        let (mut signer, _) = connect(MockDevice {
            report_other_verifying_share: Some(other),
            ..MockDevice::protocol(Some(2))
        });
        let report = signer
            .import_share("g", &shares[0].key_package().unwrap(), 3)
            .unwrap();
        let e = pinned.check_import(&report).unwrap_err().to_string();
        assert!(e.contains("verifying share"), "{e}");

        let good = ImportedShare {
            index: 1,
            threshold: 2,
            participants: 3,
            group_key: *shares[0].key_package().unwrap().verifying_key(),
            verifying_share: *shares[0].key_package().unwrap().verifying_share(),
        };
        pinned.check_import(&good).unwrap();
        let other_group = group(false);
        for (field, bad) in [
            (
                "index",
                ImportedShare {
                    index: 2,
                    ..good.clone()
                },
            ),
            (
                "threshold",
                ImportedShare {
                    threshold: 3,
                    ..good.clone()
                },
            ),
            (
                "participants",
                ImportedShare {
                    participants: 4,
                    ..good.clone()
                },
            ),
            (
                "group key",
                ImportedShare {
                    group_key: *other_group[0].key_package().unwrap().verifying_key(),
                    ..good.clone()
                },
            ),
        ] {
            let e = pinned.check_import(&bad).unwrap_err().to_string();
            assert!(e.contains(field), "{field}: {e}");
        }
    }

    fn spends() -> Vec<SpendKey> {
        vec![
            SpendKey::default(),
            SpendKey {
                path: vec![0, 5],
                taproot: None,
            },
            SpendKey {
                path: Vec::new(),
                taproot: Some(TaprootTweak::new(None)),
            },
            SpendKey {
                path: vec![1, 2],
                taproot: Some(TaprootTweak::new(Some([0x42; 32]))),
            },
        ]
    }

    #[test]
    fn device_share_verifies_for_both_parities_and_every_tweak() {
        for odd in [false, true] {
            let shares = group(odd);
            let (mut signer, _, pinned) = imported(&shares);
            for spend in spends() {
                let (package, share, signature) = round(&mut signer, &shares, &spend);
                pinned
                    .verify(&spend, &package, &share)
                    .unwrap_or_else(|e| panic!("odd={odd} {spend:?}: {e}"));
                signature.unwrap_or_else(|e| panic!("odd={odd} {spend:?}: {e}"));
                if spend.path.is_empty() && spend.taproot.is_none() {
                    continue;
                }
                assert!(
                    pinned
                        .verify(&SpendKey::default(), &package, &share)
                        .is_err(),
                    "odd={odd} {spend:?}: a share is only good for the key it was signed under"
                );
            }
        }
    }

    #[test]
    fn tampered_device_share_is_rejected() {
        for odd in [false, true] {
            let shares = group(odd);
            let (mut signer, device, pinned) = imported(&shares);
            device.lock().unwrap().tamper_share = true;
            for spend in spends() {
                let (package, share, signature) = round(&mut signer, &shares, &spend);
                assert!(signature.is_err(), "odd={odd}: the tampered share is bad");
                let e = pinned
                    .verify(&spend, &package, &share)
                    .unwrap_err()
                    .to_string();
                assert!(e.contains("does not verify"), "odd={odd} {spend:?}: {e}");
            }
        }
    }

    #[test]
    fn share_from_another_member_is_rejected() {
        let shares = group(true);
        let (mut signer, _, _) = imported(&shares);
        let (package, share, _) = round(&mut signer, &shares, &SpendKey::default());
        let pinned_other = PinnedShare::from_share(&shares[2]).unwrap();
        assert!(pinned_other
            .verify(&SpendKey::default(), &package, &share)
            .is_err());
    }

    #[test]
    fn the_device_signs_only_the_committed_message() {
        let shares = group(false);
        let (mut signer, _, _) = imported(&shares);
        let session = [3u8; 32];
        let device_commitments = signer
            .frost_commit("g", &session, &[7; 32], &SpendKey::default())
            .unwrap();
        let peer = software_peer(&shares, &SpendKey::default());
        let package = SigningPackage::new(
            BTreeMap::from([
                (
                    *shares[0].key_package().unwrap().identifier(),
                    device_commitments,
                ),
                (*peer.key_package.identifier(), peer.commitments),
            ]),
            &[8; 32],
        );
        let e = signer
            .frost_sign("g", &session, &package)
            .unwrap_err()
            .to_string();
        assert!(e.contains("message differs"), "{e}");
    }

    #[test]
    fn a_wallet_chaincode_refuses_derived_and_tweaked_keys() {
        let mut shares = group(false);
        let group_key = x_only(shares[0].key_package().unwrap().verifying_key()).unwrap();

        shares[0].metadata.wallet_chaincode = Some(legacy_chaincode(&group_key));
        let pinned = PinnedShare::from_share(&shares[0]).unwrap();
        for spend in spends() {
            pinned.spend_key(spend.path, spend.taproot).unwrap();
        }

        shares[0].metadata.wallet_chaincode = Some([0x42; 32]);
        let pinned = PinnedShare::from_share(&shares[0]).unwrap();
        pinned.spend_key(Vec::new(), None).unwrap();
        pinned
            .spend_key(Vec::new(), Some(TaprootTweak::new(None)))
            .unwrap();
        for spend in spends().into_iter().filter(|s| !s.path.is_empty()) {
            let e = pinned
                .spend_key(spend.path.clone(), spend.taproot)
                .unwrap_err()
                .to_string();
            assert!(e.contains("own chain code"), "{spend:?}: {e}");
            assert!(e.contains("--legacy-chaincode"), "{spend:?}: {e}");
            let package = SigningPackage::new(BTreeMap::new(), &[0; 32]);
            let share = SignatureShare::deserialize(&[1; 32]).unwrap();
            let e = pinned
                .verify(&spend, &package, &share)
                .unwrap_err()
                .to_string();
            assert!(e.contains("own chain code"), "{spend:?}: {e}");
        }
    }

    #[test]
    fn commit_sends_path_and_tweak() {
        let shares = group(false);
        let (mut signer, device, _) = imported(&shares);
        let spend = SpendKey {
            path: vec![0, 5],
            taproot: Some(TaprootTweak::new(Some([0xab; 32]))),
        };
        signer
            .frost_commit("g", &[1; 32], &[2; 32], &spend)
            .unwrap();
        signer
            .frost_commit(
                "g",
                &[3; 32],
                &[2; 32],
                &SpendKey {
                    path: Vec::new(),
                    taproot: Some(TaprootTweak::new(None)),
                },
            )
            .unwrap();
        signer
            .frost_commit("g", &[4; 32], &[2; 32], &SpendKey::default())
            .unwrap();
        let device = device.lock().unwrap();
        let commits: Vec<_> = device
            .requests
            .iter()
            .filter(|r| r["method"] == "frost_commit")
            .map(|r| r["params"].clone())
            .collect();
        assert_eq!(commits[0]["derivation_path"], serde_json::json!([0, 5]));
        assert_eq!(
            commits[0]["taproot_tweak"],
            serde_json::json!({"merkle_root": hex::encode([0xab; 32])})
        );
        assert_eq!(commits[1]["taproot_tweak"], serde_json::json!({}));
        assert!(commits[1].get("derivation_path").is_none());
        assert!(commits[2].get("derivation_path").is_none());
        assert!(commits[2].get("taproot_tweak").is_none());
        assert_eq!(commits[0]["message"], hex::encode([2u8; 32]));
        assert_eq!(commits[0]["session_id"], hex::encode([1u8; 32]));
    }

    #[test]
    fn sign_sends_a_signing_package() {
        let shares = group(true);
        let (mut signer, device, _) = imported(&shares);
        let (package, _, _) = round(&mut signer, &shares, &SpendKey::default());
        let device = device.lock().unwrap();
        let request = device
            .requests
            .iter()
            .find(|r| r["method"] == "frost_sign")
            .unwrap();
        assert!(request["params"].get("commitments").is_none());
        assert_eq!(
            request["params"]["signing_package"],
            hex::encode(package.serialize().unwrap())
        );
    }

    #[test]
    #[ignore]
    fn test_ping_hardware() {
        let mut signer = HardwareSigner::new("/dev/ttyACM0").unwrap();
        let info = signer.ping().unwrap();
        assert!(!info.version.is_empty());
    }
}
