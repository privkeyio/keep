// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::clock_floor::ClockFloor;
use crate::error::KeepMobileError;
use crate::policy::{PolicyBundle, POLICY_MAX_RULES_LEN, POLICY_PUBKEY_LEN, POLICY_VERSION};
use crate::storage::{SecureStorage, ShareMetadataInfo};
use crate::types::{DeviceRegistrationInfo, KeyHealthStatusInfo, WalletDescriptorInfo};
use crate::velocity::{VelocityTracker, MAX_TRACKED_TRANSACTIONS};
use crate::{
    CERT_PINS_STORAGE_KEY, CLOCK_FLOOR_STORAGE_KEY, DESCRIPTOR_HISTORY_INDEX_KEY,
    DESCRIPTOR_HISTORY_KEY_PREFIX, DESCRIPTOR_INDEX_KEY, DESCRIPTOR_KEY_PREFIX,
    HEALTH_STATUS_INDEX_KEY, HEALTH_STATUS_KEY_PREFIX, PIN_HOLDS_STORAGE_KEY,
    PIN_STORE_STORAGE_KEY, POLICY_STORAGE_KEY, TRUSTED_WARDENS_KEY, VELOCITY_STORAGE_KEY,
};

#[derive(Serialize, Deserialize, Default)]
pub(crate) struct StoredRelayConfig {
    pub(crate) frost_relays: Vec<String>,
    pub(crate) profile_relays: Vec<String>,
    #[serde(default)]
    pub(crate) bunker_relays: Vec<String>,
    #[serde(default, rename = "share_peer_policies")]
    pub(crate) peer_policies: Vec<keep_core::relay::PeerPolicyEntry>,
    #[serde(
        default,
        rename = "peer_policies",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub(crate) kfp_v1_peer_policies: Vec<keep_core::relay::KfpV1PeerPolicyEntry>,
    #[serde(default)]
    pub(crate) bunker_permissions: Vec<keep_core::relay::StoredBunkerPermission>,
    /// The bunker transport pubkey and the group signed for that
    /// `bunker_permissions` were granted under. Rotating the credentials or
    /// switching the active share changes it, so a grant made before either is
    /// not restored; untagged grants are not restored either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bunker_permissions_scope: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq)]
pub(crate) struct StoredProxyConfig {
    pub(crate) enabled: bool,
    pub(crate) port: u16,
}

impl Default for StoredProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 9050,
        }
    }
}

/// Loose ceiling on the stored policy record, applied before it is parsed.
///
/// The rules are the only variable-length field, so this is their cap plus
/// slack for the JSON envelope: the fixed fields, the hex for the 32-byte
/// pubkey and hash, and the field names.
const POLICY_RECORD_MAX_LEN: usize = POLICY_MAX_RULES_LEN + 1024;

pub(crate) fn load_policy(
    storage: &Arc<dyn SecureStorage>,
) -> Result<PolicyBundle, KeepMobileError> {
    let data = storage.load_share_by_key(POLICY_STORAGE_KEY.into())?;
    // Ahead of the parse, so the cap bounds what serde is asked to allocate
    // rather than only what it produced. The JSON carries the fixed fields plus
    // hex for the pubkey and hash, so the record cannot be smaller than the
    // rules it holds; this bounds it loosely and the exact field check below
    // still applies.
    if data.len() > POLICY_RECORD_MAX_LEN {
        return Err(KeepMobileError::InvalidPolicy {
            msg: "Stored policy record exceeds the maximum length".into(),
        });
    }
    // Deliberately without serde's message, for the same reason load_velocity
    // drops it: serde quotes the value it tripped on, the record is attacker
    // controlled before it has verified, and this error reaches a log.
    let bundle: PolicyBundle =
        serde_json::from_slice(&data).map_err(|_| KeepMobileError::InvalidPolicy {
            msg: "Failed to deserialize policy".into(),
        })?;
    // The wire format caps the rules and checks the version, and the import
    // path caps its input, but a record read straight out of storage has been
    // through neither. The version is covered by `signed_data`, so a mismatch
    // here is not forgeable; without the check a warden-signed v2 record would
    // be enforced under v1 rule semantics instead of faulting.
    if bundle.version != POLICY_VERSION {
        return Err(KeepMobileError::InvalidPolicy {
            msg: "Stored policy has an unsupported version".into(),
        });
    }
    if bundle.rules_json.len() > POLICY_MAX_RULES_LEN {
        return Err(KeepMobileError::InvalidPolicy {
            msg: "Stored policy rules exceed the maximum length".into(),
        });
    }
    Ok(bundle)
}

pub(crate) fn persist_policy(
    storage: &Arc<dyn SecureStorage>,
    bundle: &PolicyBundle,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(bundle).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize policy: {e}"),
    })?;
    storage.store_share_by_key(POLICY_STORAGE_KEY.into(), data, storage_metadata("policy"))
}

/// Loose ceiling on the stored counters, applied before they are parsed.
///
/// `record` is the only place the entry cap is enforced, and it evicts one
/// entry per call, so a record that arrives over the cap would be loaded whole
/// and would not come back under it for thousands of spends. The count is
/// checked after the parse; this bounds what serde is asked to allocate first,
/// at a generous 128 bytes per entry against a worst case nearer 75.
const VELOCITY_RECORD_MAX_LEN: usize = 128 * MAX_TRACKED_TRANSACTIONS + 1024;

const CLOCK_FLOOR_RECORD_MAX_LEN: usize = 256;

/// What reading the stored time floor found.
///
/// A record that is there and will not parse is a different statement from one
/// that could not be read. A read failure may clear on the next attempt, so it
/// refuses and is retried. A corrupt record will not, and treating it as a read
/// failure left it in place forever: nothing rewrites it, so a device that hit
/// it could never install a policy again, even after deleting the old one.
/// Reporting it apart lets the caller replace it where that is safe.
pub(crate) enum ClockFloorRead {
    Found(ClockFloor),
    Absent,
    Corrupt,
}

/// Reads the stored time floor. `Err` is a read that did not complete, which
/// the caller refuses on.
pub(crate) fn load_clock_floor(
    storage: &Arc<dyn SecureStorage>,
) -> Result<ClockFloorRead, KeepMobileError> {
    match storage.load_share_by_key(CLOCK_FLOOR_STORAGE_KEY.into()) {
        // Bounded before the parse, as the policy and counter records are. Two
        // integer fields, so anything this long is not this record.
        Ok(data) if data.len() > CLOCK_FLOOR_RECORD_MAX_LEN => Ok(ClockFloorRead::Corrupt),
        Ok(data) => Ok(serde_json::from_slice(&data)
            .map(ClockFloorRead::Found)
            .unwrap_or(ClockFloorRead::Corrupt)),
        Err(KeepMobileError::StorageNotFound) => Ok(ClockFloorRead::Absent),
        Err(e) => Err(e),
    }
}

pub(crate) fn persist_clock_floor(
    storage: &Arc<dyn SecureStorage>,
    floor: &ClockFloor,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(floor).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize the clock floor: {e}"),
    })?;
    storage.store_share_by_key(
        CLOCK_FLOOR_STORAGE_KEY.into(),
        data,
        storage_metadata("clock_floor"),
    )
}

/// The newest policy this device has accepted. Kept in its own record so that
/// rolling the policy record back to an older warden-signed bundle, which loads
/// on its own terms, is still measured against something it cannot carry with
/// it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct PolicyHighWater {
    pub(crate) created_at: u64,
    /// Hex of the bundle's `policy_hash`, which tells apart two bundles signed
    /// in the same second.
    pub(crate) policy_hash: String,
}

impl PolicyHighWater {
    pub(crate) fn of(bundle: &crate::policy::PolicyBundle) -> Self {
        Self {
            created_at: bundle.created_at,
            policy_hash: hex::encode(bundle.policy_hash),
        }
    }

    /// Whether `bundle` predates this mark: older, or of the same second with
    /// other contents.
    pub(crate) fn supersedes(&self, bundle: &crate::policy::PolicyBundle) -> bool {
        bundle.created_at < self.created_at
            || (bundle.created_at == self.created_at
                && !self
                    .policy_hash
                    .eq_ignore_ascii_case(&hex::encode(bundle.policy_hash)))
    }
}

pub(crate) enum PolicyHighWaterRead {
    Found(PolicyHighWater),
    Absent,
    Corrupt,
}

/// Two short fields, so anything this long is not this record.
const POLICY_HIGH_WATER_RECORD_MAX_LEN: usize = 256;

/// [`load_policy`] for a caller deciding whether a policy is held. A missing
/// record is `StorageNotFound` only while the high-water mark is absent too.
/// A mark that is present or corrupt says a policy was accepted here and its
/// record removed some way other than a revocation, which removes both, so
/// that is `InvalidPolicy`: a policy is held and names no signer. A mark that
/// will not read is that read's error.
pub(crate) fn load_policy_unless_missing(
    storage: &Arc<dyn SecureStorage>,
) -> Result<PolicyBundle, KeepMobileError> {
    match load_policy(storage) {
        Err(KeepMobileError::StorageNotFound) => match load_policy_high_water(storage)? {
            PolicyHighWaterRead::Absent => Err(KeepMobileError::StorageNotFound),
            PolicyHighWaterRead::Found(_) | PolicyHighWaterRead::Corrupt => {
                Err(KeepMobileError::InvalidPolicy {
                    msg: "The policy record is missing, though this device has accepted a policy"
                        .into(),
                })
            }
        },
        other => other,
    }
}

/// Reads the policy high-water mark. `Err` is a read that did not complete.
pub(crate) fn load_policy_high_water(
    storage: &Arc<dyn SecureStorage>,
) -> Result<PolicyHighWaterRead, KeepMobileError> {
    match storage.load_share_by_key(crate::POLICY_HIGH_WATER_STORAGE_KEY.into()) {
        Ok(data) if data.len() > POLICY_HIGH_WATER_RECORD_MAX_LEN => {
            Ok(PolicyHighWaterRead::Corrupt)
        }
        Ok(data) => Ok(serde_json::from_slice(&data)
            .map(PolicyHighWaterRead::Found)
            .unwrap_or(PolicyHighWaterRead::Corrupt)),
        Err(KeepMobileError::StorageNotFound) => Ok(PolicyHighWaterRead::Absent),
        Err(e) => Err(e),
    }
}

pub(crate) fn persist_policy_high_water(
    storage: &Arc<dyn SecureStorage>,
    mark: &PolicyHighWater,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(mark).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize the policy high-water mark: {e}"),
    })?;
    storage.store_share_by_key(
        crate::POLICY_HIGH_WATER_STORAGE_KEY.into(),
        data,
        storage_metadata("policy_high_water"),
    )
}

pub(crate) fn load_velocity(
    storage: &Arc<dyn SecureStorage>,
) -> Result<VelocityTracker, KeepMobileError> {
    match storage.load_share_by_key(VELOCITY_STORAGE_KEY.into()) {
        Ok(data) if data.len() > VELOCITY_RECORD_MAX_LEN => Err(KeepMobileError::StorageError {
            msg: "Velocity record exceeds the maximum length".into(),
        }),
        // Deliberately without serde's message. It quotes the value it tripped
        // on, which here is an amount or a timestamp out of the record, and this
        // error reaches a log. What a caller can act on is that the record did
        // not parse, which is the same either way.
        Ok(data) => {
            let tracker =
                VelocityTracker::from_bytes(&data).map_err(|_| KeepMobileError::StorageError {
                    msg: "Failed to deserialize velocity".into(),
                })?;
            // Refused, not trimmed. Trimming here would put a destructive write
            // back on the read path, which is the shape that made a moved clock
            // erase the history in the first place; see the note on
            // `load_descriptors`. Refusing leaves the counters unknown, and
            // unknown already denies every rule that depends on them.
            if tracker.over_capacity() {
                return Err(KeepMobileError::StorageError {
                    msg: "Velocity record holds more entries than the cap allows".into(),
                });
            }
            Ok(tracker)
        }
        Err(KeepMobileError::StorageNotFound) => Ok(VelocityTracker::new()),
        Err(e) => Err(KeepMobileError::StorageError {
            msg: format!("Failed to load velocity tracker: {e}"),
        }),
    }
}

pub(crate) fn persist_velocity(
    storage: &Arc<dyn SecureStorage>,
    tracker: &VelocityTracker,
) -> Result<(), KeepMobileError> {
    let data = tracker
        .to_bytes()
        .map_err(|e| KeepMobileError::StorageError {
            msg: format!("Failed to serialize velocity: {e}"),
        })?;
    storage.store_share_by_key(
        VELOCITY_STORAGE_KEY.into(),
        data,
        storage_metadata("velocity"),
    )
}

/// The trusted warden set and the epoch that orders changes to it.
///
/// Kept in one record so a change to the set and the advance of the epoch land
/// in a single write. Two records would let a failure between them leave the
/// set changed with the epoch unmoved, which is exactly the window a replayed
/// authorization needs.
///
/// The device id lives here too, because it scopes the epoch: an authorization
/// names both, so one signed for another device at the same epoch does not
/// verify here.
pub(crate) struct WardenSet {
    pub(crate) wardens: HashSet<[u8; POLICY_PUBKEY_LEN]>,
    pub(crate) epoch: u64,
    pub(crate) device: Option<[u8; 32]>,
    /// Set when the set was rebuilt from the stored policy's signer after its
    /// record was lost, and cleared by the next authorized change.
    pub(crate) restored: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredWardenSet {
    epoch: u64,
    wardens: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    restored: bool,
}

pub(crate) fn load_warden_set(
    storage: &Arc<dyn SecureStorage>,
) -> Result<WardenSet, KeepMobileError> {
    let data = storage.load_share_by_key(TRUSTED_WARDENS_KEY.into())?;
    // The record was a bare list of keys before the epoch existed. It is read
    // as epoch 0, which is what a device that never authorized a change holds.
    let (epoch, hex_list, device_hex, restored) =
        match serde_json::from_slice::<StoredWardenSet>(&data) {
            Ok(stored) => (stored.epoch, stored.wardens, stored.device, stored.restored),
            Err(_) => (
                0,
                serde_json::from_slice::<Vec<String>>(&data).map_err(|e| {
                    KeepMobileError::StorageError {
                        msg: format!("Failed to deserialize trusted wardens: {e}"),
                    }
                })?,
                None,
                false,
            ),
        };
    let device = device_hex
        .map(|hex_str| {
            hex::decode(&hex_str)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| KeepMobileError::StorageError {
                    msg: format!("{TRUSTED_WARDENS_KEY}: malformed device id"),
                })
        })
        .transpose()?;

    let mut wardens = HashSet::new();
    let mut malformed = Vec::new();
    for hex_str in &hex_list {
        match hex::decode(hex_str) {
            Ok(bytes) if bytes.len() == POLICY_PUBKEY_LEN => {
                let mut arr = [0u8; POLICY_PUBKEY_LEN];
                arr.copy_from_slice(&bytes);
                wardens.insert(arr);
            }
            Ok(bytes) => {
                malformed.push(format!("{hex_str}: invalid length {}", bytes.len()));
            }
            Err(e) => {
                malformed.push(format!("{hex_str}: hex decode failed: {e}"));
            }
        }
    }
    if malformed.is_empty() {
        Ok(WardenSet {
            wardens,
            epoch,
            device,
            restored,
        })
    } else {
        Err(KeepMobileError::StorageError {
            msg: format!(
                "{}: malformed wardens: {}",
                TRUSTED_WARDENS_KEY,
                malformed.join(", ")
            ),
        })
    }
}

pub(crate) fn load_trusted_wardens(
    storage: &Arc<dyn SecureStorage>,
) -> Result<HashSet<[u8; POLICY_PUBKEY_LEN]>, KeepMobileError> {
    load_warden_set(storage).map(|set| set.wardens)
}

pub(crate) fn persist_warden_set(
    storage: &Arc<dyn SecureStorage>,
    set: &WardenSet,
) -> Result<(), KeepMobileError> {
    let stored = StoredWardenSet {
        epoch: set.epoch,
        wardens: set.wardens.iter().map(hex::encode).collect(),
        device: set.device.map(hex::encode),
        restored: set.restored,
    };
    let data = serde_json::to_vec(&stored).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize trusted wardens: {e}"),
    })?;
    storage.store_share_by_key(
        TRUSTED_WARDENS_KEY.into(),
        data,
        storage_metadata("trusted_wardens"),
    )
}

pub(crate) fn load_cert_pins(
    storage: &Arc<dyn SecureStorage>,
) -> Result<Option<keep_frost_net::CertificatePinSet>, KeepMobileError> {
    Ok(Some(load_pin_store(storage)?.pins))
}

fn parse_cert_pins(
    data: &[u8],
    key: &str,
) -> Result<keep_frost_net::CertificatePinSet, KeepMobileError> {
    let (pins, malformed) =
        keep_frost_net::CertificatePinSet::from_json_bytes(data).map_err(|e| {
            KeepMobileError::StorageError {
                msg: format!("Failed to deserialize cert pins: {e}"),
            }
        })?;
    if malformed.is_empty() {
        Ok(pins)
    } else {
        Err(KeepMobileError::StorageError {
            msg: format!("{}: malformed pins: {}", key, malformed.join(", ")),
        })
    }
}

/// At-rest schema for a persisted wallet descriptor.
///
/// `SecureStorage` implementations **must** back this record with platform
/// secure storage (iOS Keychain, Android Keystore-backed) because
/// `device_registrations` contains device-returned authentication material
/// (the HMAC/registration token).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDescriptor {
    group_pubkey: String,
    external_descriptor: String,
    internal_descriptor: String,
    network: String,
    created_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    device_registrations: Vec<StoredDeviceRegistration>,
    /// Hex-encoded 32-byte canonical policy hash. `None` for legacy records
    /// written before the field was introduced; new records always set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_hash_hex: Option<String>,
    /// Monotonic descriptor version. Defaults to `1` for records written
    /// before versioning was introduced.
    #[serde(default = "default_stored_version")]
    version: u32,
    /// Hex-encoded 32-byte canonical hash of the descriptor this one
    /// supersedes. `None` for initial descriptors and legacy records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_descriptor_hash_hex: Option<String>,
    /// JSON-encoded `WalletPolicy`. Persisted as a string for FFI simplicity;
    /// older records deserialize with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_json: Option<String>,
}

fn default_stored_version() -> u32 {
    1
}

/// At-rest schema for a hardware-signer registration record.
///
/// See [`StoredDescriptor`] for secure-storage requirements. The `hmac` field,
/// when present, must be exactly `HMAC_SHA256_HEX_LEN` hex characters; entries
/// that fail this shape are dropped with a warning at load time.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredDeviceRegistration {
    pub signer_pubkey: String,
    pub wallet_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac: Option<String>,
    pub registered_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_kind: Option<String>,
    /// Hex-encoded 8 chars (4-byte BIP32 master fingerprint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_version: Option<String>,
}

const HMAC_SHA256_HEX_LEN: usize = 64;
const POLICY_HASH_HEX_LEN: usize = 64;

fn descriptor_key(group_pubkey_hex: &str) -> String {
    format!("{DESCRIPTOR_KEY_PREFIX}{group_pubkey_hex}")
}

fn descriptor_history_key(group_pubkey_hex: &str) -> String {
    format!("{DESCRIPTOR_HISTORY_KEY_PREFIX}{group_pubkey_hex}")
}

/// The most replaced versions kept per group. A save that would archive one
/// more is refused, so the history every sign request parses stays bounded.
pub(crate) const MAX_DESCRIPTOR_HISTORY: usize = 64;

fn unreadable_history(group_pubkey_hex: &str, why: impl std::fmt::Display) -> KeepMobileError {
    KeepMobileError::StorageError {
        msg: format!(
            "The descriptor history record of group {group_pubkey_hex} cannot be read ({why}), \
             so the versions it replaced are unknown. wallet_descriptor_delete resets it."
        ),
    }
}

/// The groups that have a descriptor history record. It tells a history that
/// reads as absent but was written, which a backend that reports a record it
/// cannot decrypt as absent produces, from one that was never written. Like
/// the descriptor index, an index that reads as absent is taken as a first
/// run, since nothing on this side can tell that case apart.
///
/// It only sharpens that one check, so it never fails: an index that cannot
/// be read or parsed is rebuilt, in memory, from the history records present
/// for the groups the descriptor index lists, and taken as empty when that
/// index cannot be read either. The next save or delete that changes it
/// writes the rebuilt list back. What the rebuild cannot recover is a record
/// that itself reads as absent, which loses the check until it is written
/// again. The flag is set when the list was rebuilt rather than read.
fn load_descriptor_history_index(storage: &Arc<dyn SecureStorage>) -> (Vec<String>, bool) {
    let why = match storage.load_share_by_key(DESCRIPTOR_HISTORY_INDEX_KEY.into()) {
        Ok(data) => match serde_json::from_slice(&data) {
            Ok(index) => return (index, false),
            Err(e) => e.to_string(),
        },
        Err(KeepMobileError::StorageNotFound) => return (Vec::new(), false),
        Err(e) => e.to_string(),
    };
    (rebuild_descriptor_history_index(storage, &why), true)
}

fn rebuild_descriptor_history_index(storage: &Arc<dyn SecureStorage>, why: &str) -> Vec<String> {
    match load_descriptor_index(storage) {
        Ok(groups) => {
            let rebuilt: Vec<String> = groups
                .into_iter()
                .filter(|g| storage.load_share_by_key(descriptor_history_key(g)).is_ok())
                .collect();
            tracing::warn!(
                error = %why,
                groups = rebuilt.len(),
                "The descriptor history index cannot be read; rebuilt from the history records"
            );
            rebuilt
        }
        Err(e) => {
            tracing::warn!(
                error = %why,
                index_error = %e,
                "The descriptor history index cannot be read or rebuilt; taken as empty"
            );
            Vec::new()
        }
    }
}

fn persist_descriptor_history_index(
    storage: &Arc<dyn SecureStorage>,
    index: &[String],
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(index).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize descriptor history index: {e}"),
    })?;
    storage.store_share_by_key(
        DESCRIPTOR_HISTORY_INDEX_KEY.into(),
        data,
        storage_metadata("descriptor_history_index"),
    )
}

/// The versions of a group's descriptor that a later version replaced, oldest
/// first. Empty when none was ever replaced. A history the history index lists
/// but that reads as absent is unreadable, not empty.
fn load_descriptor_history(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey_hex: &str,
) -> Result<Vec<StoredDescriptor>, KeepMobileError> {
    match storage.load_share_by_key(descriptor_history_key(group_pubkey_hex)) {
        Ok(data) => {
            serde_json::from_slice(&data).map_err(|e| unreadable_history(group_pubkey_hex, e))
        }
        Err(KeepMobileError::StorageNotFound) => {
            if load_descriptor_history_index(storage)
                .0
                .iter()
                .any(|g| g == group_pubkey_hex)
            {
                Err(unreadable_history(
                    group_pubkey_hex,
                    "it is recorded but reads as absent",
                ))
            } else {
                Ok(Vec::new())
            }
        }
        Err(e) => Err(unreadable_history(group_pubkey_hex, e)),
    }
}

fn same_descriptor(a: &StoredDescriptor, b: &StoredDescriptor) -> bool {
    a.version == b.version
        && a.external_descriptor == b.external_descriptor
        && a.internal_descriptor == b.internal_descriptor
}

/// Every stored version of a group's descriptor, the replaced ones and the
/// latest, oldest first. Empty when the group has none.
pub(crate) fn load_descriptor_versions(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey_hex: &str,
) -> Result<Vec<WalletDescriptorInfo>, KeepMobileError> {
    // The latest before the history: a save archives the version it replaces
    // before it writes the new latest, so a version replaced between the two
    // reads is still in the history read second.
    let latest = match storage.load_share_by_key(descriptor_key(group_pubkey_hex)) {
        Ok(data) => Some(
            serde_json::from_slice::<StoredDescriptor>(&data).map_err(|e| {
                KeepMobileError::StorageError {
                    msg: format!("Failed to deserialize descriptor: {e}"),
                }
            })?,
        ),
        Err(KeepMobileError::StorageNotFound) => None,
        Err(e) => return Err(e),
    };
    let mut versions = load_descriptor_history(storage, group_pubkey_hex)?;
    if let Some(latest) = latest {
        versions.retain(|v| !same_descriptor(v, &latest));
        versions.push(latest);
    }
    versions.sort_by_key(|v| v.version);
    Ok(versions.into_iter().map(stored_to_info).collect())
}

/// Before `info` is written as its group's descriptor, keep the version it
/// replaces in the group's history. A write at a lower version than the one
/// stored goes to the history instead, leaving the latest in place. A write at
/// the same version updates the latest in place when only its registrations
/// differ (a device registration), and otherwise archives the stored one, so a
/// version rewritten onto another chain keeps the old chain known.
/// Returns whether `info` is still to be written as the latest.
fn archive_replaced_descriptor(
    storage: &Arc<dyn SecureStorage>,
    info: &WalletDescriptorInfo,
) -> Result<bool, KeepMobileError> {
    let incoming = info_to_stored(info);
    let (archived, replaces_latest) = match load_descriptor(storage, &info.group_pubkey) {
        Ok(current) => {
            let current = info_to_stored(&current);
            if same_descriptor(&current, &incoming) {
                return Ok(true);
            }
            if current.version <= incoming.version {
                (current, true)
            } else {
                (incoming, false)
            }
        }
        Err(KeepMobileError::StorageNotFound) => return Ok(true),
        Err(e) => return Err(e),
    };
    let mut history = load_descriptor_history(storage, &info.group_pubkey)?;
    history.retain(|v| !same_descriptor(v, &archived));
    if history.len() >= MAX_DESCRIPTOR_HISTORY {
        return Err(KeepMobileError::StorageError {
            msg: format!(
                "Group {} already keeps {MAX_DESCRIPTOR_HISTORY} replaced descriptor versions, \
                 the most stored per group",
                info.group_pubkey
            ),
        });
    }
    history.push(archived);
    history.sort_by_key(|v| v.version);
    let data = serde_json::to_vec(&history).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize descriptor history: {e}"),
    })?;
    // The record before its index entry: an entry with no record would read
    // as an unreadable history and refuse every later save for the group,
    // while a record with no entry only loses the absent-read check.
    storage.store_share_by_key(
        descriptor_history_key(&info.group_pubkey),
        data,
        storage_metadata("descriptor_history"),
    )?;
    let (mut index, rebuilt) = load_descriptor_history_index(storage);
    if rebuilt || !index.contains(&info.group_pubkey) {
        if !index.contains(&info.group_pubkey) {
            index.push(info.group_pubkey.clone());
        }
        persist_descriptor_history_index(storage, &index)?;
    }
    Ok(replaces_latest)
}

pub(crate) fn storage_metadata(name: &str) -> ShareMetadataInfo {
    ShareMetadataInfo {
        name: name.into(),
        identifier: 0,
        threshold: 0,
        total_shares: 0,
        group_pubkey: vec![],
        did_backup: false,
    }
}

/// A descriptor index read that is safe to rewrite, or the reason it is not.
///
/// `WalletDescriptorInfo` has a hand-written `Debug` that redacts the
/// descriptors, so deriving here does not widen what a log can carry.
#[derive(Debug)]
pub(crate) struct DescriptorLoad {
    pub(crate) loaded: Vec<WalletDescriptorInfo>,
    /// Group hexes the index references whose record could not be read. Their
    /// index entries are kept and they are absent from `loaded`, so `loaded` is
    /// not the whole set whenever this is non-empty.
    pub(crate) unreadable: Vec<String>,
}

/// Read the descriptor index, yielding a value only when it is safe for a
/// caller to rewrite the index from it.
///
/// Every caller rewrites the index from what this returns, so anything short of
/// a cleanly parsed index has to be refused: a rewrite from a partial read
/// drops every reference the read did not produce, and the records it dropped
/// are then unreachable, because nothing enumerates keys.
///
/// The one case that cannot be refused is `StorageNotFound`, because a device
/// on its first run has to be able to write its first descriptor. This layer
/// relies on the backend answering that only for a key that is absent. The
/// Android implementation does: a value it cannot decrypt is a
/// `StorageException`, and a read never deletes. A backend that reported an
/// unreadable value as absent, or wiped one on a failed read, would have its
/// index believed empty here, and there is no sound check on this side for
/// either; the tests below pin what this layer does under such a backend.
///
/// So what this function guarantees is that a corrupt index is never parsed as
/// empty and that no read on this side writes. An index that stays unreadable
/// refuses every save and delete until
/// [`repair_descriptor_index`] replaces it.
fn load_descriptor_index(storage: &Arc<dyn SecureStorage>) -> Result<Vec<String>, KeepMobileError> {
    match storage.load_share_by_key(DESCRIPTOR_INDEX_KEY.into()) {
        Ok(data) => serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
            msg: format!("{DESCRIPTOR_INDEX_CORRUPT_MSG}: {e}"),
        }),
        Err(KeepMobileError::StorageNotFound) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Held across every read and rewrite of the descriptor index. The index is
/// one record rewritten whole, so two writers that each read it and write back
/// their own addition would drop the other's; a descriptor save can start from
/// a peer's coordination round at any moment.
static DESCRIPTOR_INDEX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn descriptor_index_lock() -> std::sync::MutexGuard<'static, ()> {
    DESCRIPTOR_INDEX_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Prefix of the error a corrupt index blob produces. A corrupt index refuses
/// every descriptor write, and recovering needs an explicit user-confirmed
/// reset rather than an automatic rebuild from a list that can under-report,
/// so the message has to be recognizable to the layer that offers it. The
/// repair returns it too when that reset was not confirmed.
pub(crate) const DESCRIPTOR_INDEX_CORRUPT_MSG: &str = "Descriptor index is unreadable";

fn persist_descriptor_index(
    storage: &Arc<dyn SecureStorage>,
    index: &[String],
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(index).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize descriptor index: {e}"),
    })?;
    storage.store_share_by_key(
        DESCRIPTOR_INDEX_KEY.into(),
        data,
        storage_metadata("descriptor_index"),
    )
}

/// Load every descriptor the index references, without ever writing to it.
///
/// A read path must not prune. Pruning is a write that makes an absence
/// permanent, and a failed read does not prove absence: a record can fail to
/// decrypt and still be there. An entry whose record cannot be read therefore
/// stays, costing one failed read per call, which is the cheap half of the
/// trade. `delete_descriptor` is the one place an entry is removed, because it
/// is the one place a descriptor is known to be going away.
pub(crate) fn load_descriptors(
    storage: &Arc<dyn SecureStorage>,
) -> Result<DescriptorLoad, KeepMobileError> {
    let index = load_descriptor_index(storage)?;
    Ok(load_listed_descriptors(storage, index, false))
}

/// The descriptors recorded for `groups`, read one by one without the index.
/// With `skip_absent`, a group with no record is left out of `unreadable`: a
/// group the index never listed may simply have no descriptor.
pub(crate) fn load_listed_descriptors(
    storage: &Arc<dyn SecureStorage>,
    groups: impl IntoIterator<Item = String>,
    skip_absent: bool,
) -> DescriptorLoad {
    let mut loaded = Vec::new();
    let mut unreadable = Vec::new();
    for group_hex in groups {
        match storage.load_share_by_key(descriptor_key(&group_hex)) {
            Ok(data) => match serde_json::from_slice::<StoredDescriptor>(&data) {
                Ok(stored) => loaded.push(stored_to_info(stored)),
                Err(e) => {
                    tracing::warn!("Descriptor for {group_hex} will not deserialize: {e}");
                    unreadable.push(group_hex);
                }
            },
            Err(KeepMobileError::StorageNotFound) if skip_absent => {}
            Err(e) => {
                tracing::warn!("Cannot read the descriptor for {group_hex}: {e}");
                unreadable.push(group_hex);
            }
        }
    }
    DescriptorLoad { loaded, unreadable }
}

/// Add to the descriptor index each of `held` whose descriptor record is not
/// proven absent, keeping every entry it already lists, and return the result.
///
/// An index that cannot be read or parsed is replaced only with
/// `replace_unreadable`, because `held` can under-report and the replacement
/// cannot be undone: the entries the old index held for groups outside `held`
/// are unlisted until saved again, and nothing enumerates keys to find them.
/// Nothing is ever removed otherwise, and a record that fails to
/// read keeps its entry like any other, so running this again once more shares
/// read back recovers what an earlier run missed. Refused when `held` is empty,
/// since a share list that came back empty is as likely a fault as a device
/// with nothing to list.
pub(crate) fn repair_descriptor_index(
    storage: &Arc<dyn SecureStorage>,
    held: impl IntoIterator<Item = String>,
    replace_unreadable: bool,
) -> Result<Vec<String>, KeepMobileError> {
    let held: std::collections::BTreeSet<String> = held.into_iter().collect();
    if held.is_empty() {
        return Err(KeepMobileError::InvalidInput {
            msg: "No shares are listed to repair the descriptor index from".into(),
        });
    }
    let _index_lock = descriptor_index_lock();
    let current = match load_descriptor_index(storage) {
        Ok(index) => Some(index),
        Err(_) if replace_unreadable => None,
        Err(e) => return Err(e),
    };
    let replaced = current.is_none();
    if replaced {
        tracing::warn!("Replacing the descriptor index, which cannot be read");
    }
    let mut index = current.unwrap_or_default();
    let listed = index.len();
    for group in held {
        if index.contains(&group) {
            continue;
        }
        match storage.load_share_by_key(descriptor_key(&group)) {
            Err(KeepMobileError::StorageNotFound) => {}
            _ => index.push(group),
        }
    }
    if replaced || index.len() != listed {
        persist_descriptor_index(storage, &index)?;
    }
    Ok(index)
}

pub(crate) fn load_descriptor(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey_hex: &str,
) -> Result<WalletDescriptorInfo, KeepMobileError> {
    let data = storage.load_share_by_key(descriptor_key(group_pubkey_hex))?;
    let stored: StoredDescriptor =
        serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
            msg: format!("Failed to deserialize descriptor: {e}"),
        })?;
    Ok(stored_to_info(stored))
}

pub(crate) fn persist_descriptor(
    storage: &Arc<dyn SecureStorage>,
    info: &WalletDescriptorInfo,
) -> Result<(), KeepMobileError> {
    if info.version == 0 {
        return Err(KeepMobileError::StorageError {
            msg: "refusing to persist descriptor with version 0 (versions start at 1)".into(),
        });
    }
    match info.policy_hash_hex.as_deref() {
        Some(h) if h.len() == POLICY_HASH_HEX_LEN && h.chars().all(|c| c.is_ascii_hexdigit()) => {
            if h.chars().all(|c| c == '0') {
                return Err(KeepMobileError::StorageError {
                    msg: "refusing to persist descriptor with placeholder all-zero policy_hash"
                        .into(),
                });
            }
        }
        Some(_) => {
            return Err(KeepMobileError::StorageError {
                msg: format!("policy_hash_hex must be {POLICY_HASH_HEX_LEN} hex characters"),
            });
        }
        None => {}
    }
    let stored = info_to_stored(info);
    let data = serde_json::to_vec(&stored).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize descriptor: {e}"),
    })?;

    // Index first, then the record. Both orders can fail in between, so the
    // choice is which half-applied state to leave. An index entry with no
    // record is benign and self-correcting: the load path reports it as
    // unreadable without pruning it, and a retry finds the entry already
    // present and just writes the record. A record with no index entry is not:
    // it is invisible to every list, and on a device whose index did not exist
    // yet it is indistinguishable from the index being unreadable, which the
    // read below refuses, so a retry would stay refused.
    // For a group already in the index this read is a pure gate: nothing below
    // writes the index. A transient index fault therefore refuses an update
    // that would have been safe, which costs the caller its work (a device
    // registration discards the HMAC it just obtained from the signer and has
    // to repeat the exchange). Accepted because the alternative is another
    // read to decide, which can fault the same way, to save a retry rather
    // than any data.
    // The same lock covers the history, which is also one record rewritten
    // whole, and the write of the latest, so two saves cannot both archive
    // the version they read and lose one of theirs.
    let _index_lock = descriptor_index_lock();
    let mut index = load_descriptor_index(storage)?;
    if !index.contains(&info.group_pubkey) {
        index.push(info.group_pubkey.clone());
        persist_descriptor_index(storage, &index)?;
    }
    // History first: a failure between the two leaves the replaced version in
    // both places, which the reader dedupes, rather than in neither.
    if archive_replaced_descriptor(storage, info)? {
        storage.store_share_by_key(
            descriptor_key(&info.group_pubkey),
            data,
            storage_metadata("descriptor"),
        )?;
    }
    Ok(())
}

pub(crate) fn is_valid_hmac_hex(s: &str) -> bool {
    s.len() == HMAC_SHA256_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn stored_to_info(stored: StoredDescriptor) -> WalletDescriptorInfo {
    let device_registrations = stored
        .device_registrations
        .into_iter()
        .filter_map(|r| {
            if let Some(h) = r.hmac.as_deref() {
                if !is_valid_hmac_hex(h) {
                    tracing::warn!(
                        signer = %r.signer_pubkey,
                        hmac_len = h.len(),
                        "dropping device_registration with malformed hmac"
                    );
                    return None;
                }
            }
            Some(DeviceRegistrationInfo {
                signer_pubkey: r.signer_pubkey,
                wallet_name: r.wallet_name,
                hmac: r.hmac,
                registered_at: r.registered_at,
                device_kind: r.device_kind,
                fingerprint_hex: r.fingerprint_hex,
                firmware_version: r.firmware_version,
            })
        })
        .collect();
    WalletDescriptorInfo {
        group_pubkey: stored.group_pubkey,
        external_descriptor: stored.external_descriptor,
        internal_descriptor: stored.internal_descriptor,
        network: stored.network,
        created_at: stored.created_at,
        device_registrations,
        policy_hash_hex: stored.policy_hash_hex,
        version: stored.version,
        previous_descriptor_hash_hex: stored.previous_descriptor_hash_hex,
        policy_json: stored.policy_json,
    }
}

fn info_to_stored(info: &WalletDescriptorInfo) -> StoredDescriptor {
    StoredDescriptor {
        group_pubkey: info.group_pubkey.clone(),
        external_descriptor: info.external_descriptor.clone(),
        internal_descriptor: info.internal_descriptor.clone(),
        network: info.network.clone(),
        created_at: info.created_at,
        policy_hash_hex: info.policy_hash_hex.clone(),
        policy_json: info.policy_json.clone(),
        device_registrations: info
            .device_registrations
            .iter()
            .map(|r| StoredDeviceRegistration {
                signer_pubkey: r.signer_pubkey.clone(),
                wallet_name: r.wallet_name.clone(),
                hmac: r.hmac.clone(),
                registered_at: r.registered_at,
                device_kind: r.device_kind.clone(),
                fingerprint_hex: r.fingerprint_hex.clone(),
                firmware_version: r.firmware_version.clone(),
            })
            .collect(),
        version: info.version,
        previous_descriptor_hash_hex: info.previous_descriptor_hash_hex.clone(),
    }
}

pub(crate) fn delete_descriptor(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey_hex: &str,
) -> Result<(), KeepMobileError> {
    // Read the index before deleting the record, or a refusal here reports a
    // failure for a descriptor that is already gone and that no list can show.
    let _index_lock = descriptor_index_lock();
    let mut index = load_descriptor_index(storage)?;
    // The history index entry goes before any record, so a delete that stops
    // partway leaves at worst a history record with no entry, which only loses
    // the absent-read check, never an entry that refuses the group's next
    // save once its record is gone.
    let (mut history_index, rebuilt) = load_descriptor_history_index(storage);
    let listed = history_index.iter().position(|k| k == group_pubkey_hex);
    if let Some(pos) = listed {
        history_index.swap_remove(pos);
    }
    if rebuilt || listed.is_some() {
        persist_descriptor_history_index(storage, &history_index)?;
    }
    // The latest first: a failure past it leaves only replaced versions, which
    // a retry clears, never a latest whose history is gone.
    storage.delete_share_by_key(descriptor_key(group_pubkey_hex))?;
    match storage.delete_share_by_key(descriptor_history_key(group_pubkey_hex)) {
        Ok(()) | Err(KeepMobileError::StorageNotFound) => {}
        Err(e) => return Err(e),
    }

    if let Some(pos) = index.iter().position(|k| k == group_pubkey_hex) {
        index.swap_remove(pos);
        persist_descriptor_index(storage, &index)?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct StoredHealthStatus {
    group_pubkey: String,
    share_index: u16,
    last_check_timestamp: u64,
    responsive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
}

fn health_status_key(group_pubkey_hex: &str, share_index: u16) -> String {
    format!("{HEALTH_STATUS_KEY_PREFIX}{group_pubkey_hex}_{share_index}")
}

fn load_health_index(storage: &Arc<dyn SecureStorage>) -> Vec<String> {
    match storage.load_share_by_key(HEALTH_STATUS_INDEX_KEY.into()) {
        Ok(data) => serde_json::from_slice(&data).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

fn persist_health_index(
    storage: &Arc<dyn SecureStorage>,
    index: &[String],
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(index).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize health index: {e}"),
    })?;
    storage.store_share_by_key(
        HEALTH_STATUS_INDEX_KEY.into(),
        data,
        storage_metadata("health_index"),
    )
}

pub(crate) fn existing_created_at(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey_hex: &str,
    share_index: u16,
) -> Option<u64> {
    load_stored_health_status(storage, group_pubkey_hex, share_index).and_then(|s| s.created_at)
}

fn load_stored_health_status(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey_hex: &str,
    share_index: u16,
) -> Option<StoredHealthStatus> {
    let key = health_status_key(group_pubkey_hex, share_index);
    storage
        .load_share_by_key(key)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
}

pub(crate) fn persist_health_status(
    storage: &Arc<dyn SecureStorage>,
    info: &KeyHealthStatusInfo,
) -> Result<(), KeepMobileError> {
    let stored = StoredHealthStatus {
        group_pubkey: info.group_pubkey.clone(),
        share_index: info.share_index,
        last_check_timestamp: info.last_check_timestamp,
        responsive: info.responsive,
        created_at: Some(info.created_at),
    };
    let data = serde_json::to_vec(&stored).map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize health status: {e}"),
    })?;
    let key = health_status_key(&info.group_pubkey, info.share_index);
    storage.store_share_by_key(key.clone(), data, storage_metadata("health_status"))?;

    let mut index = load_health_index(storage);
    if !index.contains(&key) {
        index.push(key);
        persist_health_index(storage, &index)?;
    }
    Ok(())
}

pub(crate) fn load_health_statuses(storage: &Arc<dyn SecureStorage>) -> Vec<KeyHealthStatusInfo> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let index = load_health_index(storage);
    let mut results = Vec::new();
    let mut live_keys = Vec::with_capacity(index.len());
    for key in &index {
        let Some(data) = storage.load_share_by_key(key.clone()).ok() else {
            continue;
        };
        let Some(stored) = serde_json::from_slice::<StoredHealthStatus>(&data).ok() else {
            continue;
        };
        live_keys.push(key.clone());
        let stale_age = now
            .checked_sub(stored.last_check_timestamp)
            .unwrap_or(u64::MAX);
        results.push(KeyHealthStatusInfo {
            group_pubkey: stored.group_pubkey,
            share_index: stored.share_index,
            last_check_timestamp: stored.last_check_timestamp,
            responsive: stored.responsive,
            created_at: stored.created_at.unwrap_or(stored.last_check_timestamp),
            is_stale: stale_age >= keep_core::wallet::KEY_HEALTH_STALE_THRESHOLD_SECS,
            is_critical: stale_age >= keep_core::wallet::KEY_HEALTH_CRITICAL_THRESHOLD_SECS,
        });
    }
    if live_keys.len() < index.len() {
        let _ = persist_health_index(storage, &live_keys);
    }
    results
}

pub(crate) fn load_relay_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<StoredRelayConfig>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            let config: StoredRelayConfig =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize relay config: {e}"),
                })?;
            Ok(Some(config))
        }
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => {
            tracing::warn!("failed to load relay config for key {key}: {e}");
            Err(e)
        }
    }
}

pub(crate) fn persist_relay_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    config: &StoredRelayConfig,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(config).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize relay config: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("relay_config"))
}

pub(crate) fn load_proxy_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<StoredProxyConfig>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            let config: StoredProxyConfig =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize proxy config: {e}"),
                })?;
            Ok(Some(config))
        }
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => {
            tracing::warn!("failed to load proxy config: {e}");
            Err(e)
        }
    }
}

pub(crate) fn persist_proxy_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    config: &StoredProxyConfig,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(config).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize proxy config: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("proxy_config"))
}

/// Opt-in strict certificate pinning. When enabled, a relay with no
/// pre-provisioned pin is rejected at connect (fail-closed) instead of
/// trusted-on-first-use, closing the first-connection MitM window. Defaults to
/// disabled so existing deployments are not broken until the operator has staged
/// each relay's pin.
#[derive(Serialize, Deserialize, Default)]
pub(crate) struct StoredStrictPinConfig {
    pub(crate) enabled: bool,
}

pub(crate) fn load_strict_pin_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<StoredStrictPinConfig>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            let config: StoredStrictPinConfig =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize strict pin config: {e}"),
                })?;
            Ok(Some(config))
        }
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => {
            tracing::warn!("failed to load strict pin config: {e}");
            Err(e)
        }
    }
}

pub(crate) fn persist_strict_pin_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    config: &StoredStrictPinConfig,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(config).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize strict pin config: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("strict_pin_config"))
}

/// Hosts whose certificate pin the user removed. None is trusted on first
/// use again until the user stages a new pin or releases the hold.
///
/// `every_unpinned_host` holds every host. It stands in when the hosts to
/// hold could not be read, so that loss fails closed while the user can
/// still release hosts one at a time.
///
/// Releases are not stored: a stored one could be revived by setting the
/// clock back into its window long after it lapsed. Earlier builds wrote a
/// `released` field here, which is ignored.
#[derive(Serialize, Deserialize, Default)]
pub(crate) struct StoredPinHolds {
    pub(crate) hosts: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub(crate) every_unpinned_host: bool,
}

impl StoredPinHolds {
    pub(crate) fn every_unpinned_host() -> Self {
        Self {
            every_unpinned_host: true,
            ..Self::default()
        }
    }

    pub(crate) fn holds(&self, host: &str) -> bool {
        self.every_unpinned_host || self.hosts.contains(host)
    }
}

/// Certificate pins and the holds on hosts that lost theirs, kept in one
/// record so a pin removal and its hold land together or not at all.
#[derive(Default)]
pub(crate) struct PinStore {
    pub(crate) pins: keep_frost_net::CertificatePinSet,
    pub(crate) holds: StoredPinHolds,
}

fn read_holds(value: Option<serde_json::Value>) -> StoredPinHolds {
    value
        .and_then(|v| serde_json::from_value::<StoredPinHolds>(v).ok())
        // Earlier builds kept a relay URL's trailing dot in the host they held,
        // and hosts are now named without it, so a hold saved as
        // `relay.example.com.` must still hold, and be releasable as,
        // `relay.example.com`.
        .map(|mut holds| {
            holds.hosts = holds
                .hosts
                .into_iter()
                .map(|h| h.strip_suffix('.').map(str::to_string).unwrap_or(h))
                .collect();
            holds
        })
        .unwrap_or_else(|| {
            tracing::warn!("unreadable certificate pin holds, holding every unpinned host");
            StoredPinHolds::every_unpinned_host()
        })
}

fn load_optional(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<Vec<u8>>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => Ok(Some(data)),
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The record's pins and holds, or where none has been written yet, the two
/// separate records earlier builds kept. Malformed pins are refused, as they
/// always were. Unreadable holds read as holding every unpinned host, which
/// stays closed and is repaired on the next write.
pub(crate) fn load_pin_store(
    storage: &Arc<dyn SecureStorage>,
) -> Result<PinStore, KeepMobileError> {
    if let Some(data) = load_optional(storage, PIN_STORE_STORAGE_KEY)? {
        let mut record: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&data)
            .map_err(|e| KeepMobileError::StorageError {
                msg: format!("Failed to deserialize the certificate pin store: {e}"),
            })?;
        let pins = record
            .remove("pins")
            .ok_or_else(|| KeepMobileError::StorageError {
                msg: "the certificate pin store has no pins".into(),
            })?;
        let pins = serde_json::to_vec(&pins).map_err(|e| KeepMobileError::StorageError {
            msg: format!("Failed to read cert pins: {e}"),
        })?;
        return Ok(PinStore {
            pins: parse_cert_pins(&pins, PIN_STORE_STORAGE_KEY)?,
            holds: read_holds(record.remove("holds")),
        });
    }
    let pins = match load_optional(storage, CERT_PINS_STORAGE_KEY)? {
        Some(data) => parse_cert_pins(&data, CERT_PINS_STORAGE_KEY)?,
        None => keep_frost_net::CertificatePinSet::default(),
    };
    let holds = match load_optional(storage, PIN_HOLDS_STORAGE_KEY)? {
        Some(data) => read_holds(serde_json::from_slice(&data).ok()),
        None => StoredPinHolds::default(),
    };
    Ok(PinStore { pins, holds })
}

/// The hosts the stored pins name, read even when the pins are malformed,
/// and the holds. Hosts are None when not even that much can be read.
pub(crate) fn load_pin_store_leniently(
    storage: &Arc<dyn SecureStorage>,
) -> Result<(Option<Vec<String>>, StoredPinHolds), KeepMobileError> {
    fn hosts_of(pins: Option<serde_json::Value>) -> Option<Vec<String>> {
        match pins? {
            serde_json::Value::Object(map) => Some(map.into_iter().map(|(k, _)| k).collect()),
            _ => None,
        }
    }
    if let Some(data) = load_optional(storage, PIN_STORE_STORAGE_KEY)? {
        return Ok(
            match serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&data) {
                Ok(mut record) => (
                    hosts_of(record.remove("pins")),
                    read_holds(record.remove("holds")),
                ),
                Err(_) => (None, StoredPinHolds::every_unpinned_host()),
            },
        );
    }
    let hosts = match load_optional(storage, CERT_PINS_STORAGE_KEY)? {
        Some(data) => hosts_of(serde_json::from_slice(&data).ok()),
        None => Some(Vec::new()),
    };
    let holds = match load_optional(storage, PIN_HOLDS_STORAGE_KEY)? {
        Some(data) => read_holds(serde_json::from_slice(&data).ok()),
        None => StoredPinHolds::default(),
    };
    Ok((hosts, holds))
}

/// Write pins and holds as one record. The records earlier builds kept are
/// then removed. One left behind is never read again, since this record
/// takes precedence.
pub(crate) fn persist_pin_store(
    storage: &Arc<dyn SecureStorage>,
    store: &PinStore,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(&serde_json::json!({
        "pins": store.pins.to_hex_map(),
        "holds": store.holds,
    }))
    .map_err(|e| KeepMobileError::StorageError {
        msg: format!("Failed to serialize the certificate pin store: {e}"),
    })?;
    storage.store_share_by_key(
        PIN_STORE_STORAGE_KEY.into(),
        data,
        storage_metadata("cert_pin_store"),
    )?;
    for key in [CERT_PINS_STORAGE_KEY, PIN_HOLDS_STORAGE_KEY] {
        match storage.delete_share_by_key(key.into()) {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => {}
            Err(e) => tracing::warn!("an earlier certificate pin record was not removed: {e}"),
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
pub(crate) struct StoredBunkerConfig {
    pub(crate) enabled: bool,
    #[serde(default)]
    pub(crate) authorized_clients: Vec<String>,
    /// Moved on by every write to the client list or settings, so a config
    /// save from an older read is refused.
    #[serde(default)]
    pub(crate) client_list_revision: u64,
    /// Hex-encoded 32-byte transport secret key. The bunker:// pubkey is derived
    /// from this key, so persisting it keeps the bunker URL stable across service
    /// restarts. Stored in the same SQLCipher-backed SecureStorage as the FROST
    /// share material. `Option` + `serde(default)` keeps pre-existing configs
    /// (written before this field existed) deserializable.
    #[serde(default)]
    pub(crate) transport_secret: Option<String>,
    /// Connect secret embedded in the bunker:// URL. Persisted alongside the
    /// transport key so saved client sessions keep authenticating after a restart.
    #[serde(default)]
    pub(crate) connect_secret: Option<String>,
    /// Clients a revoke has dropped and rotated the connect secret for, but
    /// whose persisted grants may not be gone yet. The grants live in another
    /// record, so the two writes cannot be one, and a start finishes the
    /// revoke before it serves. Hex pubkeys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_revokes: Vec<String>,
    /// As `pending_revokes`, for a revoke of every client.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) pending_revoke_all: bool,
    /// Clients a `nostrconnect://` accept listed and has not settled. Written
    /// with the listing and cleared only once the accept settles, or once its
    /// rollback has both dropped the client's grants and unlisted it, so one
    /// whose rollback could not finish is still marked after a restart. A
    /// start neither restores such a client's grants nor keeps it listed.
    /// Hex pubkeys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) unsettled_nostrconnect: Vec<String>,
    /// The relays each client a `nostrconnect://` accept listed picked, as
    /// the accept checked and joined them, which a start joins again. Keyed
    /// by hex pubkey, written with the listing and dropped with it.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) nostrconnect_relays: std::collections::BTreeMap<String, Vec<String>>,
    /// What each client was listed as, keyed by hex pubkey. Written once,
    /// when the client is listed, and dropped with the listing. A client
    /// listed before this existed has no entry.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) client_metadata: std::collections::BTreeMap<String, StoredClientMetadata>,
    /// Set only on the device-wide record from before bunker state was kept
    /// per account: the lowercase hex group it is being moved to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) migrated_to: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredClientMetadata {
    pub(crate) name: String,
    /// Unix seconds.
    pub(crate) connected_at: u64,
}

impl StoredBunkerConfig {
    /// Records `client` as listed now under `name`, unless it already has an
    /// entry.
    pub(crate) fn note_listed(
        &mut self,
        client: &nostr_sdk::PublicKey,
        name: impl FnOnce() -> String,
    ) {
        self.client_metadata
            .entry(client.to_hex())
            .or_insert_with(|| StoredClientMetadata {
                name: name(),
                connected_at: nostr_sdk::Timestamp::now().as_secs(),
            });
    }

    /// Drops the entries of clients `listed` does not hold.
    pub(crate) fn retain_metadata(&mut self, listed: impl Fn(&nostr_sdk::PublicKey) -> bool) {
        self.client_metadata
            .retain(|client, _| nostr_sdk::PublicKey::from_hex(client).is_ok_and(|pk| listed(&pk)));
    }
}

pub(crate) fn load_bunker_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<StoredBunkerConfig>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            // The JSON holds the transport and connect secrets in plaintext.
            let data = Zeroizing::new(data);
            let config: StoredBunkerConfig =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize bunker config: {e}"),
                })?;
            Ok(Some(config))
        }
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => {
            tracing::warn!("failed to load bunker config: {e}");
            Err(e)
        }
    }
}

pub(crate) fn persist_bunker_config(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    config: &StoredBunkerConfig,
) -> Result<(), KeepMobileError> {
    let data =
        Zeroizing::new(
            serde_json::to_vec(config).map_err(|e| KeepMobileError::StorageError {
                msg: format!("failed to serialize bunker config: {e}"),
            })?,
        );
    storage.store_share_by_key(key.into(), data.to_vec(), storage_metadata("bunker_config"))
}

/// A list of lowercase group hex under `key`, empty when none is stored, and
/// `None` when the record loads but does not parse or names anything other
/// than a group.
pub(crate) fn load_group_set(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<Vec<String>>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => Ok(serde_json::from_slice::<Vec<String>>(&data)
            .ok()
            .filter(|groups| groups.iter().all(|g| is_group_hex(g)))),
        Err(KeepMobileError::StorageNotFound) => Ok(Some(Vec::new())),
        Err(e) => Err(e),
    }
}

fn is_group_hex(group: &str) -> bool {
    group.len() == 64
        && group
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The marks from before bunker state was per account still to apply, and
/// the accounts, as lowercase group hex, still to apply them to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredLegacyMarks {
    pub(crate) revoke_all: bool,
    pub(crate) rotate: bool,
    pub(crate) groups: Vec<String>,
}

/// What `load_legacy_marks` found.
pub(crate) enum LegacyMarksRead {
    Absent,
    Plan(StoredLegacyMarks),
    /// The record loads but does not parse or names anything other than a
    /// group.
    Corrupt,
}

/// The plan under `key`. An error when the record is there but will not
/// load, which may pass, so a caller writes nothing over it.
pub(crate) fn load_legacy_marks(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<LegacyMarksRead, KeepMobileError> {
    let data = match storage.load_share_by_key(key.into()) {
        Ok(data) => data,
        Err(KeepMobileError::StorageNotFound) => return Ok(LegacyMarksRead::Absent),
        Err(e) => return Err(e),
    };
    Ok(serde_json::from_slice::<StoredLegacyMarks>(&data)
        .ok()
        .filter(|plan| plan.groups.iter().all(|g| is_group_hex(g)))
        .map_or(LegacyMarksRead::Corrupt, LegacyMarksRead::Plan))
}

/// Stores `plan` under `key`, deleting the record once no group is left.
pub(crate) fn persist_legacy_marks(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    plan: &StoredLegacyMarks,
) -> Result<(), KeepMobileError> {
    if plan.groups.is_empty() {
        return match storage.delete_share_by_key(key.into()) {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => Ok(()),
            Err(e) => Err(e),
        };
    }
    let data = serde_json::to_vec(plan).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize the bunker marks to apply: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("legacy_marks"))
}

/// Stores `groups` under `key`, deleting the record when there are none.
pub(crate) fn persist_group_set(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    groups: &[String],
) -> Result<(), KeepMobileError> {
    if groups.is_empty() {
        return match storage.delete_share_by_key(key.into()) {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => Ok(()),
            Err(e) => Err(e),
        };
    }
    let data = serde_json::to_vec(groups).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize group list: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("group_list"))
}

/// The clients a revoke asked to cut off that may not be cut off yet, either
/// some as lowercase hex or every client.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RevokeTargets {
    All,
    Clients(BTreeSet<String>),
}

impl RevokeTargets {
    /// Adds `other`, so a pending revoke of every client stays one.
    pub(crate) fn add(&mut self, other: &RevokeTargets) {
        match (&mut *self, other) {
            (Self::All, _) => {}
            (_, Self::All) => *self = Self::All,
            (Self::Clients(clients), Self::Clients(more)) => clients.extend(more.iter().cloned()),
        }
    }

    /// Takes out what a finished revoke of `done` covered, and whether
    /// anything is left.
    pub(crate) fn remove(&mut self, done: &RevokeTargets) -> bool {
        match (&mut *self, done) {
            (_, Self::All) => return false,
            (Self::All, _) => {}
            (Self::Clients(clients), Self::Clients(gone)) => clients.retain(|c| !gone.contains(c)),
        }
        !matches!(self, Self::Clients(clients) if clients.is_empty())
    }
}

/// The revokes still owed, by lowercase group hex, empty when none is
/// stored, and `None` when the record loads but does not parse or names
/// anything other than groups and client keys.
pub(crate) fn load_revoke_targets(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<BTreeMap<String, RevokeTargets>>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => Ok(
            serde_json::from_slice::<BTreeMap<String, RevokeTargets>>(&data)
                .ok()
                .filter(|pending| {
                    pending.iter().all(|(group, targets)| {
                        is_group_hex(group)
                            && match targets {
                                RevokeTargets::All => true,
                                RevokeTargets::Clients(clients) => {
                                    clients.iter().all(|c| is_group_hex(c))
                                }
                            }
                    })
                }),
        ),
        Err(KeepMobileError::StorageNotFound) => Ok(Some(BTreeMap::new())),
        Err(e) => Err(e),
    }
}

/// Stores `pending` under `key`, deleting the record when nothing is owed.
pub(crate) fn persist_revoke_targets(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    pending: &BTreeMap<String, RevokeTargets>,
) -> Result<(), KeepMobileError> {
    if pending.is_empty() {
        return match storage.delete_share_by_key(key.into()) {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => Ok(()),
            Err(e) => Err(e),
        };
    }
    let data = serde_json::to_vec(pending).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize the revokes still owed: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("revoke_targets"))
}

pub(crate) fn load_kill_switch(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<bool, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            let enabled: bool =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize kill switch: {e}"),
                })?;
            Ok(enabled)
        }
        Err(KeepMobileError::StorageNotFound) => Ok(false),
        Err(e) => {
            tracing::warn!("failed to load kill switch: {e}");
            Err(e)
        }
    }
}

pub(crate) fn persist_kill_switch(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    enabled: bool,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(&enabled).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize kill switch: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("kill_switch"))
}

/// The current DKG stash schema. Bumped when the wire shape of the marker or
/// secret changes so a reader can branch on format instead of guessing.
pub(crate) const DKG_STASH_SCHEMA_VERSION: u8 = 1;

/// The non-sensitive half of a pending DKG stash: enough to answer "is a share
/// waiting to be recovered, and how?" without touching the auth-gated secret.
/// Lives under the `__keep_` metadata namespace so `pending_dkg_share` and the
/// `frost_run_dkg` pre-flight can read it with no biometric prompt. Every added
/// field carries `#[serde(default)]` so widening the schema can never turn an
/// older marker into a fail-closed brick.
#[derive(Serialize, Deserialize)]
pub(crate) struct PendingDkgMarker {
    #[serde(default)]
    pub(crate) schema_version: u8,
    pub(crate) name: String,
    pub(crate) group_pubkey_hex: String,
    /// `true` for the on-device DKG path: the ceremony passphrase is ephemeral,
    /// so the secret's at-rest protection is bound to the device vault
    /// (auth-gated Keystore alias) and the passphrase is stashed inside it —
    /// recovery needs only a vault unlock. `false` for the manual QR-import path,
    /// where the user knows the passphrase and supplies it to `recover_dkg_share`.
    #[serde(default)]
    pub(crate) vault_protected: bool,
}

/// The sensitive half of a pending DKG stash: the passphrase-encrypted share
/// export and, for the vault-protected DKG path, the ephemeral ceremony
/// passphrase needed to decrypt it. Stored under a dedicated key the platform
/// routes to an auth-gated (`requireUserAuth`) alias, so at rest it is not
/// app-uid-readable and loading it costs a vault unlock. Read only by
/// `recover_dkg_share`.
#[derive(Serialize, Deserialize)]
pub(crate) struct PendingDkgSecret {
    #[serde(default)]
    pub(crate) schema_version: u8,
    pub(crate) share_export: Zeroizing<String>,
    /// The ephemeral ceremony passphrase, present only for the vault-protected
    /// DKG path. Absent for QR import, where the user supplies it. Never leaves
    /// the auth-gated blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vault_passphrase: Option<Zeroizing<String>>,
}

pub(crate) fn persist_pending_dkg_marker(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    marker: &PendingDkgMarker,
) -> Result<(), KeepMobileError> {
    let data = serde_json::to_vec(marker).map_err(|e| KeepMobileError::StorageError {
        msg: format!("failed to serialize pending DKG marker: {e}"),
    })?;
    storage.store_share_by_key(key.into(), data, storage_metadata("dkg_pending"))
}

pub(crate) fn load_pending_dkg_marker(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<PendingDkgMarker>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            let marker =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize pending DKG marker: {e}"),
                })?;
            Ok(Some(marker))
        }
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn persist_pending_dkg_secret(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
    secret: &PendingDkgSecret,
) -> Result<(), KeepMobileError> {
    // The serialized blob holds the plaintext share export and ceremony
    // passphrase; scrub the local copy once storage has taken its own.
    let data =
        Zeroizing::new(
            serde_json::to_vec(secret).map_err(|e| KeepMobileError::StorageError {
                msg: format!("failed to serialize pending DKG secret: {e}"),
            })?,
        );
    storage.store_share_by_key(key.into(), data.to_vec(), storage_metadata("dkg_secret"))
}

pub(crate) fn load_pending_dkg_secret(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<Option<PendingDkgSecret>, KeepMobileError> {
    match storage.load_share_by_key(key.into()) {
        Ok(data) => {
            // The loaded blob is plaintext secret material; scrub it after parse.
            let data = Zeroizing::new(data);
            let secret =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("failed to deserialize pending DKG secret: {e}"),
                })?;
            Ok(Some(secret))
        }
        Err(KeepMobileError::StorageNotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn delete_pending_dkg_stash(
    storage: &Arc<dyn SecureStorage>,
    marker_key: &str,
    secret_key: &str,
) -> Result<(), KeepMobileError> {
    // Delete the marker first: it is what gates "is anything pending?". If that
    // fails, the stash is still whole and recovery finishes it. The other way
    // round would leave a marker that refuses new runs while pointing at a
    // secret that is already gone, or keep a discard from ever unblocking them
    // when the secret's storage cannot be opened. A secret left alone is never
    // read, and `frost_run_dkg` sweeps it.
    delete_if_present(storage, marker_key)?;
    delete_if_present(storage, secret_key)
}

pub(crate) fn delete_if_present(
    storage: &Arc<dyn SecureStorage>,
    key: &str,
) -> Result<(), KeepMobileError> {
    match storage.delete_share_by_key(key.into()) {
        Ok(()) | Err(KeepMobileError::StorageNotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod descriptor_index_tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    type Records = HashMap<String, Vec<u8>>;

    /// Keyed storage reproducing the fault modes a backend can produce, which
    /// are not the same as "the read returns an error". The Android backend
    /// produced the two collapsing ones below before it reported absent and
    /// unreadable apart and stopped wiping on a failed read.
    #[derive(Default)]
    struct FaultyStorage {
        records: Mutex<HashMap<String, Vec<u8>>>,
        /// Reads of these keys fail with `StorageError`, the record intact.
        unreadable: Mutex<HashSet<String>>,
        /// Reads of these keys answer `StorageNotFound` while the record is
        /// still there, as a backend that collapses absent and unreadable
        /// does.
        unreadable_as_not_found: Mutex<HashSet<String>>,
        /// Reads of these keys delete the record and then fail, as a backend
        /// that clears a value it cannot decrypt does.
        wipe_on_read: Mutex<HashSet<String>>,
        /// Writes to these keys fail, the previous contents intact.
        unwritable: Mutex<HashSet<String>>,
        /// Every key deleted, in order.
        deleted: Mutex<Vec<String>>,
        /// After the next read of any of these keys, every record is
        /// replaced with these, as a concurrent writer landing right after
        /// that read would leave them.
        after_read: Mutex<Option<(Vec<String>, Records)>>,
    }

    impl FaultyStorage {
        fn raw(&self, key: &str) -> Option<Vec<u8>> {
            self.records.lock().unwrap().get(key).cloned()
        }

        fn index(&self) -> Vec<String> {
            let data = self
                .raw(DESCRIPTOR_INDEX_KEY)
                .expect("index was never written");
            serde_json::from_slice(&data).expect("index is not valid json")
        }

        fn fault(&self, field: &Mutex<HashSet<String>>, key: &str) {
            field.lock().unwrap().insert(key.into());
        }

        fn clear_faults(&self) {
            self.unwritable.lock().unwrap().clear();
            self.unreadable.lock().unwrap().clear();
            self.unreadable_as_not_found.lock().unwrap().clear();
            self.wipe_on_read.lock().unwrap().clear();
        }
    }

    impl SecureStorage for FaultyStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            unimplemented!()
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            unimplemented!()
        }
        fn has_share(&self) -> bool {
            false
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            None
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            unimplemented!()
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            if self.unwritable.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageError {
                    msg: "cannot write right now".into(),
                });
            }
            self.records.lock().unwrap().insert(key, data);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            if self.wipe_on_read.lock().unwrap().contains(&key) {
                self.records.lock().unwrap().remove(&key);
                return Err(KeepMobileError::StorageError {
                    msg: "decrypt failed, entry wiped".into(),
                });
            }
            if self.unreadable_as_not_found.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageNotFound);
            }
            if self.unreadable.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageError {
                    msg: "cannot decrypt right now".into(),
                });
            }
            let read = self
                .records
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound);
            let mut after_read = self.after_read.lock().unwrap();
            if after_read
                .as_ref()
                .is_some_and(|(keys, _)| keys.contains(&key))
            {
                let (_, records) = after_read.take().unwrap();
                *self.records.lock().unwrap() = records;
            }
            read
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            vec![]
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            self.records.lock().unwrap().remove(&key);
            self.deleted.lock().unwrap().push(key);
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            None
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, _: Option<String>) -> Result<(), KeepMobileError> {
            Ok(())
        }
    }

    const AA: &str = "aa";
    const BB: &str = "bb";
    const CC: &str = "cc";

    fn descriptor(group_hex: &str) -> WalletDescriptorInfo {
        WalletDescriptorInfo {
            group_pubkey: group_hex.into(),
            external_descriptor: "wpkh(xpub.../0/*)".into(),
            internal_descriptor: "wpkh(xpub.../1/*)".into(),
            network: "bitcoin".into(),
            created_at: 1_700_000_000,
            device_registrations: vec![],
            policy_hash_hex: None,
            version: 1,
            previous_descriptor_hash_hex: None,
            policy_json: None,
        }
    }

    fn storage_with(groups: &[&str]) -> (Arc<FaultyStorage>, Arc<dyn SecureStorage>) {
        let faulty = Arc::new(FaultyStorage::default());
        let storage: Arc<dyn SecureStorage> = faulty.clone();
        for group in groups {
            persist_descriptor(&storage, &descriptor(group)).unwrap();
        }
        assert_eq!(faulty.index().len(), groups.len());
        (faulty, storage)
    }

    fn unlist(faulty: &FaultyStorage, group: &str) {
        let index: Vec<String> = faulty.index().into_iter().filter(|g| g != group).collect();
        faulty.records.lock().unwrap().insert(
            DESCRIPTOR_INDEX_KEY.into(),
            serde_json::to_vec(&index).unwrap(),
        );
    }

    // On a readable index the repair only adds: an entry for a group not held
    // here stays, and a held group whose record is stored comes back.
    #[test]
    fn repairing_a_readable_index_only_adds() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        unlist(&faulty, BB);
        let index = repair_descriptor_index(&storage, [BB.to_string()], false).unwrap();
        assert_eq!(index, vec![AA.to_string(), BB.to_string()]);
        assert_eq!(faulty.index(), index);
    }

    // An index that fails on every read is replaced. A held group whose record
    // will not read keeps an entry like any other, and only a record proven
    // absent is left out.
    #[test]
    fn an_index_that_will_not_read_is_replaced_keeping_unreadable_records() {
        let (faulty, storage) = storage_with(&[AA, BB, CC]);
        faulty.fault(&faulty.unreadable, DESCRIPTOR_INDEX_KEY);
        faulty.fault(&faulty.unreadable, &descriptor_key(BB));
        assert!(persist_descriptor(&storage, &descriptor(CC)).is_err());

        let held = || [BB, AA, AA, "dd"].map(String::from);
        assert!(
            repair_descriptor_index(&storage, held(), false).is_err(),
            "a read that fails may succeed later, so it is not replaced unasked"
        );
        let index = repair_descriptor_index(&storage, held(), true).unwrap();
        assert_eq!(index, vec![AA.to_string(), BB.to_string()]);

        faulty.clear_faults();
        assert_eq!(faulty.index(), index);
        persist_descriptor(&storage, &descriptor(CC)).unwrap();
        assert_eq!(
            faulty.index(),
            vec![AA.to_string(), BB.to_string(), CC.to_string()]
        );
    }

    // An index that will not parse is replaced only when asked to, since the
    // share list it is rebuilt from can under-report.
    #[test]
    fn an_index_that_will_not_parse_is_replaced_only_when_asked() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty
            .records
            .lock()
            .unwrap()
            .insert(DESCRIPTOR_INDEX_KEY.into(), b"not json".to_vec());
        let err = repair_descriptor_index(&storage, [AA.to_string()], false).unwrap_err();
        assert!(
            matches!(&err, KeepMobileError::StorageError { msg } if msg.contains(DESCRIPTOR_INDEX_CORRUPT_MSG))
        );
        assert_eq!(
            faulty.raw(DESCRIPTOR_INDEX_KEY).unwrap(),
            b"not json".to_vec()
        );
        let index = repair_descriptor_index(&storage, [AA.to_string()], true).unwrap();
        assert_eq!(index, vec![AA.to_string()]);
        assert_eq!(faulty.index(), index);
    }

    // A share list that came back empty is as likely a fault as a device with
    // nothing to list, so it replaces nothing.
    #[test]
    fn repairing_from_no_shares_is_refused() {
        let (faulty, storage) = storage_with(&[AA]);
        faulty
            .records
            .lock()
            .unwrap()
            .insert(DESCRIPTOR_INDEX_KEY.into(), b"not json".to_vec());
        assert!(repair_descriptor_index(&storage, Vec::new(), true).is_err());
        assert_eq!(
            faulty.raw(DESCRIPTOR_INDEX_KEY).unwrap(),
            b"not json".to_vec()
        );
    }

    // One prefs key that will not decrypt fails every descriptor in a single
    // pass, so pruning on a read failure emptied the index and left every
    // surviving record unreferenced.
    #[test]
    fn an_unreadable_descriptor_keeps_its_index_entry() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty.fault(&faulty.unreadable, &descriptor_key(AA));
        faulty.fault(&faulty.unreadable, &descriptor_key(BB));

        let load = load_descriptors(&storage).unwrap();
        assert!(load.loaded.is_empty());
        assert_eq!(load.unreadable, vec![AA.to_string(), BB.to_string()]);
        assert_eq!(faulty.index().len(), 2, "a read path must not prune");

        faulty.clear_faults();
        assert_eq!(
            load_descriptors(&storage).unwrap().loaded.len(),
            2,
            "both descriptors come back once storage recovers"
        );
    }

    // The fault Android actually produces for a record it cannot decrypt: the
    // read answers `StorageNotFound` while the record is still on disk. Pruning
    // on `StorageNotFound` treated this as proof of absence.
    #[test]
    fn a_descriptor_that_reads_as_absent_keeps_its_index_entry() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty.fault(&faulty.unreadable_as_not_found, &descriptor_key(AA));

        let load = load_descriptors(&storage).unwrap();
        assert_eq!(load.loaded.len(), 1);
        assert_eq!(load.unreadable, vec![AA.to_string()]);
        assert_eq!(faulty.index(), vec![AA.to_string(), BB.to_string()]);

        faulty.clear_faults();
        assert_eq!(load_descriptors(&storage).unwrap().loaded.len(), 2);
    }

    // A record that reads but will not deserialize is kept too: a version skew
    // looks the same as corruption from here.
    #[test]
    fn a_descriptor_that_will_not_deserialize_keeps_its_index_entry() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        storage
            .store_share_by_key(
                descriptor_key(AA),
                b"not json".to_vec(),
                storage_metadata("descriptor"),
            )
            .unwrap();

        let load = load_descriptors(&storage).unwrap();
        assert_eq!(load.loaded.len(), 1);
        assert_eq!(load.unreadable, vec![AA.to_string()]);
        assert_eq!(faulty.index(), vec![AA.to_string(), BB.to_string()]);
    }

    // Even a record that is genuinely gone keeps its entry, because nothing
    // available here proves absence and the entry costs one failed read.
    // `delete_descriptor` is the one place an entry is removed.
    #[test]
    fn a_read_path_never_prunes_the_index() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        storage.delete_share_by_key(descriptor_key(AA)).unwrap();

        let load = load_descriptors(&storage).unwrap();
        assert_eq!(load.loaded.len(), 1);
        assert_eq!(load.loaded[0].group_pubkey, BB);
        assert_eq!(load.unreadable, vec![AA.to_string()]);
        assert_eq!(faulty.index(), vec![AA.to_string(), BB.to_string()]);
    }

    // Android wipes the entry before it reports the failure, so keeping the
    // index entry is not a path back to the record. What it does buy is that
    // the reference is still there to be refused over, instead of a later save
    // silently rebuilding the index without it.
    #[test]
    fn a_wiped_descriptor_still_keeps_its_index_entry() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty.fault(&faulty.wipe_on_read, &descriptor_key(AA));

        let load = load_descriptors(&storage).unwrap();
        assert_eq!(load.unreadable, vec![AA.to_string()]);
        assert!(
            faulty.raw(&descriptor_key(AA)).is_none(),
            "the backend destroyed the record on the failed read"
        );
        assert_eq!(faulty.index(), vec![AA.to_string(), BB.to_string()]);
    }

    // Characterization, not an endorsement: an index that reads as absent is
    // treated as a first run, which is what lets a genuine first device save its
    // first descriptor. A backend that reported an index it cannot decrypt as
    // absent would therefore cost the references it held. The Android backend
    // reports the two apart; this pins what this layer does under one that
    // does not.
    #[test]
    fn an_index_that_reads_as_absent_is_treated_as_a_first_run() {
        let (faulty, storage) = storage_with(&[AA]);
        faulty.fault(&faulty.unreadable_as_not_found, DESCRIPTOR_INDEX_KEY);

        assert!(
            load_descriptors(&storage).unwrap().loaded.is_empty(),
            "the surviving reference is not reported"
        );
        persist_descriptor(&storage, &descriptor(BB)).expect("and the save proceeds");

        faulty.clear_faults();
        assert_eq!(
            faulty.index(),
            vec![BB.to_string()],
            "losing the reference the unreadable index held, which only the \
             platform can prevent"
        );
        assert!(
            faulty.raw(&descriptor_key(AA)).is_some(),
            "the record itself survives, so the platform fix recovers it"
        );
    }

    // The one fault-to-destructive-write chain this layer cannot break, start to
    // finish, under a backend that destroys a value it cannot decrypt before
    // reporting. The next read then answers `StorageNotFound`, which is
    // indistinguishable from a first run, and the save after that writes an
    // index holding only the new descriptor. Every step after the first is this
    // code behaving exactly as documented, which is why the break has to come
    // from the backend. The Android backend no longer wipes on a failed read.
    #[test]
    fn a_wiped_index_read_leads_to_a_truncated_index_on_the_next_save() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty.fault(&faulty.wipe_on_read, DESCRIPTOR_INDEX_KEY);

        load_descriptors(&storage).expect_err("the read refuses, having destroyed the index");
        assert!(
            faulty.raw(DESCRIPTOR_INDEX_KEY).is_none(),
            "the backend wiped the index on the failed read"
        );

        faulty.clear_faults();
        assert!(
            load_descriptors(&storage).unwrap().loaded.is_empty(),
            "the index is now genuinely gone, so it reads as a first run"
        );
        persist_descriptor(&storage, &descriptor(CC)).unwrap();
        assert_eq!(
            faulty.index(),
            vec![CC.to_string()],
            "and the next save writes only the new descriptor"
        );
        for group in [AA, BB] {
            assert!(
                faulty.raw(&descriptor_key(group)).is_some(),
                "while both records survive, now unreferenced and unreachable"
            );
        }
    }

    // The worst of the index writers: persist read the index, got an empty vec
    // from the swallowed failure, and wrote back an index holding only the new
    // descriptor, dropping every other wallet reference on the device.
    #[test]
    fn persisting_a_descriptor_refuses_an_unreadable_index() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty.fault(&faulty.unreadable, DESCRIPTOR_INDEX_KEY);

        let err = persist_descriptor(&storage, &descriptor(CC))
            .expect_err("an unreadable index must not be rewritten");
        assert!(
            matches!(&err, KeepMobileError::StorageError { msg } if msg.contains("cannot decrypt")),
            "the index read is what refused, not a validation check: {err}"
        );
        assert!(
            faulty.raw(&descriptor_key(CC)).is_none(),
            "the index is read before the record is written, so a refusal leaves no orphan"
        );

        faulty.clear_faults();
        assert_eq!(faulty.index(), vec![AA.to_string(), BB.to_string()]);
    }

    #[test]
    fn deleting_a_descriptor_refuses_an_unreadable_index() {
        let (faulty, storage) = storage_with(&[AA, BB]);
        faulty.fault(&faulty.unreadable, DESCRIPTOR_INDEX_KEY);

        delete_descriptor(&storage, AA).expect_err("an unreadable index must not be rewritten");
        assert!(
            faulty.raw(&descriptor_key(AA)).is_some(),
            "the index is read before the delete, so a refused delete destroys nothing"
        );

        faulty.clear_faults();
        assert_eq!(faulty.index(), vec![AA.to_string(), BB.to_string()]);
    }

    // A first run has no index and no descriptor records, so the first save
    // still works.
    #[test]
    fn a_missing_index_reads_as_empty_on_a_first_run() {
        let faulty = Arc::new(FaultyStorage::default());
        let storage: Arc<dyn SecureStorage> = faulty.clone();

        assert!(load_descriptors(&storage).unwrap().loaded.is_empty());
        persist_descriptor(&storage, &descriptor(AA)).unwrap();
        assert_eq!(faulty.index(), vec![AA.to_string()]);
    }

    // A corrupt index is not an empty one, and its error is recognizable so the
    // layer above can offer an explicit reset.
    #[test]
    fn a_corrupt_index_is_not_treated_as_empty() {
        let faulty = Arc::new(FaultyStorage::default());
        let storage: Arc<dyn SecureStorage> = faulty.clone();
        storage
            .store_share_by_key(
                DESCRIPTOR_INDEX_KEY.into(),
                b"not json".to_vec(),
                storage_metadata("descriptor_index"),
            )
            .unwrap();

        let err = load_descriptors(&storage)
            .expect_err("a corrupt index must surface, not read as empty");
        assert!(
            matches!(&err, KeepMobileError::StorageError { msg } if msg.contains(DESCRIPTOR_INDEX_CORRUPT_MSG)),
            "a corrupt index needs a recognizable error: {err}"
        );
        persist_descriptor(&storage, &descriptor(AA))
            .expect_err("a corrupt index must not be overwritten");
        assert_eq!(
            faulty.raw(DESCRIPTOR_INDEX_KEY).unwrap(),
            b"not json".to_vec()
        );
    }

    // The half-applied state the write order is chosen for. An index entry whose
    // record never landed is reported, never pruned, and a retry completes the
    // save; the reverse order would leave a record no list can see, on a device
    // whose absent index the read path then refuses, so the retry stays refused.
    #[test]
    fn an_index_entry_whose_record_failed_to_write_is_recoverable() {
        let (faulty, storage) = storage_with(&[AA]);
        faulty.fault(&faulty.unwritable, &descriptor_key(BB));

        persist_descriptor(&storage, &descriptor(BB)).expect_err("the record write fails");
        assert_eq!(
            faulty.index(),
            vec![AA.to_string(), BB.to_string()],
            "the index entry landed first"
        );
        assert!(
            faulty.raw(&descriptor_key(BB)).is_none(),
            "the record did not"
        );

        let load = load_descriptors(&storage).unwrap();
        assert_eq!(load.loaded.len(), 1);
        assert_eq!(load.unreadable, vec![BB.to_string()]);
        assert_eq!(
            faulty.index(),
            vec![AA.to_string(), BB.to_string()],
            "and the read path still does not prune it"
        );

        faulty.clear_faults();
        persist_descriptor(&storage, &descriptor(BB)).expect("the retry completes the save");
        assert_eq!(
            faulty.index(),
            vec![AA.to_string(), BB.to_string()],
            "with no duplicate entry"
        );
        assert_eq!(load_descriptors(&storage).unwrap().loaded.len(), 2);
    }

    fn error_text(e: KeepMobileError) -> String {
        match e {
            KeepMobileError::StorageError { msg } => msg,
            e => e.to_string(),
        }
    }

    fn empty_storage() -> (Arc<FaultyStorage>, Arc<dyn SecureStorage>) {
        let faulty = Arc::new(FaultyStorage::default());
        let storage: Arc<dyn SecureStorage> = faulty.clone();
        (faulty, storage)
    }

    fn version(group_hex: &str, version: u32, chain: &str) -> WalletDescriptorInfo {
        WalletDescriptorInfo {
            external_descriptor: format!("tr(xpub-{chain}/0/*)"),
            internal_descriptor: format!("tr(xpub-{chain}/1/*)"),
            version,
            ..descriptor(group_hex)
        }
    }

    fn versions_of(storage: &Arc<dyn SecureStorage>, group: &str) -> Vec<(u32, String)> {
        load_descriptor_versions(storage, group)
            .unwrap()
            .into_iter()
            .map(|v| (v.version, v.external_descriptor))
            .collect()
    }

    // A save that lands between the reader's two reads cannot hide the version
    // it replaces: the latest read first still holds it, or the history read
    // second already does. The save lands after whichever of the two records
    // is read first, so a reader that read the history first sees it absent
    // and the latest already replaced.
    #[test]
    fn a_save_between_the_two_reads_keeps_every_version() {
        let (_, writer) = empty_storage();
        persist_descriptor(&writer, &version(AA, 1, "a")).unwrap();
        let (faulty, storage) = empty_storage();
        *faulty.records.lock().unwrap() = writer_records(&writer);
        persist_descriptor(&writer, &version(AA, 2, "b")).unwrap();
        *faulty.after_read.lock().unwrap() = Some((
            vec![descriptor_key(AA), descriptor_history_key(AA)],
            writer_records(&writer),
        ));
        assert_eq!(
            versions_of(&storage, AA),
            vec![(1, "tr(xpub-a/0/*)".into())]
        );
        assert!(faulty.after_read.lock().unwrap().is_none());
        assert_eq!(
            versions_of(&storage, AA),
            vec![(1, "tr(xpub-a/0/*)".into()), (2, "tr(xpub-b/0/*)".into())]
        );
    }

    fn writer_records(storage: &Arc<dyn SecureStorage>) -> Records {
        [
            DESCRIPTOR_INDEX_KEY.to_string(),
            DESCRIPTOR_HISTORY_INDEX_KEY.to_string(),
            descriptor_key(AA),
            descriptor_history_key(AA),
        ]
        .into_iter()
        .filter_map(|k| storage.load_share_by_key(k.clone()).ok().map(|v| (k, v)))
        .collect()
    }

    // The history is written before the latest, so a latest write that fails
    // leaves the replaced version in both records. It is read once, and the
    // retry completes the move.
    #[test]
    fn a_failed_latest_write_leaves_one_copy_of_the_replaced_version() {
        let (faulty, storage) = empty_storage();
        persist_descriptor(&storage, &version(AA, 1, "a")).unwrap();
        faulty.fault(&faulty.unwritable, &descriptor_key(AA));
        assert!(persist_descriptor(&storage, &version(AA, 2, "b")).is_err());
        assert!(faulty.raw(&descriptor_history_key(AA)).is_some());
        assert_eq!(load_descriptor(&storage, AA).unwrap().version, 1);
        assert_eq!(
            versions_of(&storage, AA),
            vec![(1, "tr(xpub-a/0/*)".into())]
        );

        faulty.clear_faults();
        persist_descriptor(&storage, &version(AA, 2, "b")).unwrap();
        assert_eq!(
            versions_of(&storage, AA),
            vec![(1, "tr(xpub-a/0/*)".into()), (2, "tr(xpub-b/0/*)".into())]
        );
    }

    // A history that cannot be read refuses every save that would archive,
    // naming the record and the reset, and a same-version update still goes
    // through. A history recorded as written that reads as absent is
    // unreadable too, while a group that never had one reads as empty.
    #[test]
    fn an_unreadable_history_refuses_an_archiving_save() {
        let (faulty, storage) = empty_storage();
        persist_descriptor(&storage, &version(AA, 1, "a")).unwrap();
        storage
            .store_share_by_key(
                descriptor_history_key(AA),
                b"not json".to_vec(),
                storage_metadata("descriptor_history"),
            )
            .unwrap();
        let e = persist_descriptor(&storage, &version(AA, 2, "b"))
            .map(|_| ())
            .map_err(error_text)
            .unwrap_err();
        assert!(e.contains("descriptor history record of group aa"), "{e}");
        assert!(e.contains("wallet_descriptor_delete resets it"), "{e}");
        assert_eq!(load_descriptor(&storage, AA).unwrap().version, 1);
        persist_descriptor(&storage, &version(AA, 1, "a")).unwrap();

        persist_descriptor(&storage, &version(BB, 1, "a")).unwrap();
        persist_descriptor(&storage, &version(BB, 2, "b")).unwrap();
        faulty.fault(&faulty.unreadable_as_not_found, &descriptor_history_key(BB));
        let e = error_text(load_descriptor_versions(&storage, BB).unwrap_err());
        assert!(e.contains("reads as absent"), "{e}");
        assert!(persist_descriptor(&storage, &version(BB, 3, "c")).is_err());

        persist_descriptor(&storage, &version(CC, 1, "a")).unwrap();
        faulty.fault(&faulty.unreadable_as_not_found, &descriptor_history_key(CC));
        assert_eq!(versions_of(&storage, CC).len(), 1);
    }

    // A version rewritten onto another descriptor at the same number keeps the
    // one it replaced, while a change to the registrations alone does not.
    #[test]
    fn a_same_version_with_another_descriptor_is_archived() {
        let (_, storage) = empty_storage();
        persist_descriptor(&storage, &version(AA, 1, "a")).unwrap();
        let mut registered = version(AA, 1, "a");
        registered
            .device_registrations
            .push(DeviceRegistrationInfo {
                signer_pubkey: "ee".repeat(32),
                wallet_name: "signer".into(),
                hmac: None,
                registered_at: 1,
                device_kind: None,
                fingerprint_hex: None,
                firmware_version: None,
            });
        persist_descriptor(&storage, &registered).unwrap();
        assert_eq!(versions_of(&storage, AA).len(), 1);
        assert_eq!(
            load_descriptor(&storage, AA)
                .unwrap()
                .device_registrations
                .len(),
            1
        );

        persist_descriptor(&storage, &version(AA, 1, "b")).unwrap();
        assert_eq!(
            versions_of(&storage, AA),
            vec![(1, "tr(xpub-a/0/*)".into()), (1, "tr(xpub-b/0/*)".into())]
        );
        assert_eq!(
            load_descriptor(&storage, AA).unwrap().external_descriptor,
            "tr(xpub-b/0/*)"
        );
    }

    // The latest goes first, so a delete that stops partway never leaves a
    // latest without the versions it replaced.
    #[test]
    fn a_delete_removes_the_latest_before_the_history() {
        let (faulty, storage) = empty_storage();
        persist_descriptor(&storage, &version(AA, 1, "a")).unwrap();
        persist_descriptor(&storage, &version(AA, 2, "b")).unwrap();
        delete_descriptor(&storage, AA).unwrap();
        assert_eq!(
            *faulty.deleted.lock().unwrap(),
            vec![descriptor_key(AA), descriptor_history_key(AA)]
        );
        assert!(versions_of(&storage, AA).is_empty());
        assert!(load_descriptor_history_index(&storage).0.is_empty());
        persist_descriptor(&storage, &version(AA, 1, "c")).unwrap();
        assert_eq!(versions_of(&storage, AA).len(), 1);
    }

    // The history keeps at most `MAX_DESCRIPTOR_HISTORY` replaced versions, and
    // a save that would archive one more is refused with the latest intact.
    #[test]
    fn the_history_is_capped() {
        let (_, storage) = empty_storage();
        let last = MAX_DESCRIPTOR_HISTORY as u32 + 1;
        for v in 1..=last {
            persist_descriptor(&storage, &version(AA, v, &v.to_string())).unwrap();
        }
        assert_eq!(versions_of(&storage, AA).len(), MAX_DESCRIPTOR_HISTORY + 1);
        let e = persist_descriptor(&storage, &version(AA, last + 1, "over"))
            .map(|_| ())
            .map_err(error_text)
            .unwrap_err();
        assert!(
            e.contains("already keeps 64 replaced descriptor versions"),
            "{e}"
        );
        assert_eq!(load_descriptor(&storage, AA).unwrap().version, last);
    }

    // An index of the groups with history that cannot be read is rebuilt from
    // the history records present, so archiving saves, the version reads that
    // the co-signer source and backups use, and deletes all go on, and a
    // history that exists is still found. The first write replaces it.
    #[test]
    fn an_unreadable_history_index_is_rebuilt_from_the_records() {
        let (faulty, storage) = empty_storage();
        persist_descriptor(&storage, &version(AA, 1, "a")).unwrap();
        persist_descriptor(&storage, &version(AA, 2, "b")).unwrap();
        persist_descriptor(&storage, &version(BB, 1, "a")).unwrap();
        storage
            .store_share_by_key(
                DESCRIPTOR_HISTORY_INDEX_KEY.into(),
                b"not json".to_vec(),
                storage_metadata("descriptor_history_index"),
            )
            .unwrap();
        assert_eq!(
            load_descriptor_history_index(&storage),
            (vec![AA.to_string()], true)
        );
        assert_eq!(versions_of(&storage, AA).len(), 2);
        assert_eq!(versions_of(&storage, BB).len(), 1);

        // Characterization of the limit: a history that itself reads as absent
        // while the index is unreadable cannot be rebuilt into it, so it reads
        // as no history.
        faulty.fault(&faulty.unreadable_as_not_found, &descriptor_history_key(AA));
        assert_eq!(versions_of(&storage, AA).len(), 1);
        faulty.clear_faults();

        persist_descriptor(&storage, &version(BB, 2, "b")).unwrap();
        let index: Vec<String> =
            serde_json::from_slice(&faulty.raw(DESCRIPTOR_HISTORY_INDEX_KEY).unwrap()).unwrap();
        assert_eq!(index, vec![AA.to_string(), BB.to_string()]);
        assert_eq!(versions_of(&storage, BB).len(), 2);

        storage
            .store_share_by_key(
                DESCRIPTOR_HISTORY_INDEX_KEY.into(),
                b"not json".to_vec(),
                storage_metadata("descriptor_history_index"),
            )
            .unwrap();
        delete_descriptor(&storage, AA).unwrap();
        assert!(versions_of(&storage, AA).is_empty());
        assert_eq!(
            load_descriptor_history_index(&storage),
            (vec![BB.to_string()], false)
        );

        // With the descriptor index unreadable too, it is taken as empty and
        // the existing history is still read.
        faulty.fault(&faulty.unreadable, DESCRIPTOR_HISTORY_INDEX_KEY);
        faulty.fault(&faulty.unreadable, DESCRIPTOR_INDEX_KEY);
        assert!(load_descriptor_history_index(&storage).0.is_empty());
        assert_eq!(versions_of(&storage, BB).len(), 2);
    }
}
