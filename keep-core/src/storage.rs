// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Persistent encrypted storage backend.
use std::fs;
use std::path::{Path, PathBuf};

use tracing::{debug, trace, warn};

use crate::agent::{AgentCredential, MAX_AGENT_CREDENTIALS};
use crate::backend::{
    AtomicOp, RedbBackend, StorageBackend, AGENT_CREDENTIALS_TABLE, AGENT_LEDGERS_TABLE,
    CONFIG_TABLE, DESCRIPTORS_TABLE, HEALTH_STATUS_TABLE, KEYS_TABLE, PENDING_TOMBSTONES_TABLE,
    RELAY_CONFIGS_TABLE, SECRETS_TABLE, SECRET_SEALS_TABLE, SHARES_TABLE, STATE_VERSIONS_TABLE,
};
use crate::crypto::{self, Argon2Params, EncryptedData, SecretKey, SALT_SIZE};
use crate::error::{KeepError, Result, StorageError};
use crate::frost::StoredShare;
use crate::keys::KeyRecord;
use crate::rate_limit;
use crate::relay::{self, RelayConfig};
use crate::secret::{SecretRecord, ThresholdSeal};
use crate::wallet::{KeyHealthStatus, WalletDescriptor};

use bincode::Options;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The config key the freeze of every agent is stored under.
pub(crate) const AGENT_FREEZE: &[u8] = b"agent_freeze";

/// The config key the agent freeze epoch is stored under.
const AGENT_FREEZE_EPOCH: &[u8] = b"agent_freeze_epoch";

/// The config key noting a data key rotation under way.
const ROTATION_IN_PROGRESS: &[u8] = b"rotation_in_progress";

/// How far a seeded freeze epoch is shifted from the current Unix time in
/// seconds.
const SEEDED_EPOCH_SHIFT: u32 = 24;

/// A freeze epoch for a vault whose epoch cannot be read or is missing:
/// the later of the current Unix time and `floor_secs` (the latest time the
/// audit log recorded), in seconds, shifted left 24 bits, with 23 random low
/// bits. The gateway applies an unfreeze only at the exact current epoch, so
/// the new epoch must equal no epoch a held-back unfreeze could carry.
/// Epochs count up by one from 0 per freeze and unfreeze, so reaching this
/// one by counting would take 2^24 of them for every second since 1970; an
/// earlier seed was made at an earlier time as the log saw it, so it is lower
/// by at least 2^24 per second between them, less the 2^23 the random bits
/// span; and two seeds in the same second, or after the wall clock stepped
/// back past the log's last entry, meet only when 23 random bits do.
fn seeded_epoch(floor_secs: i64) -> Result<u64> {
    let now = chrono::Utc::now().timestamp();
    // Capped so a seed always leaves room to count up from it.
    let secs = u64::try_from(now.max(floor_secs).max(1))
        .unwrap_or(1)
        .min((u64::MAX >> SEEDED_EPOCH_SHIFT) - 1);
    let low = u32::from_le_bytes(crypto::try_random_bytes::<4>()?) & ((1 << 23) - 1);
    Ok((secs << SEEDED_EPOCH_SHIFT) | u64::from(low))
}

/// The freeze epoch moved by a freeze or a clear of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochMoved {
    /// The new epoch.
    pub epoch: u64,
    /// The old epoch could not be read, so this one was seeded.
    pub seeded: bool,
}

/// What [`Storage::epoch_write`] prepared.
struct EpochWrite {
    next: u64,
    seeded: bool,
    value: Vec<u8>,
    ledgers: Vec<Vec<u8>>,
}

impl EpochWrite {
    fn ops<'a>(&'a self, ledgers: &'a [(&'a [u8], &'a [u8])]) -> Vec<AtomicOp<'a>> {
        std::iter::once(AtomicOp {
            table: CONFIG_TABLE,
            key: AGENT_FREEZE_EPOCH,
            value: Some(&self.value),
        })
        .chain(
            ledgers
                .iter()
                .zip(&self.ledgers)
                .map(|((key, _), value)| AtomicOp {
                    table: AGENT_LEDGERS_TABLE,
                    key,
                    value: Some(value),
                }),
        )
        .collect()
    }

    fn result(&self) -> EpochMoved {
        EpochMoved {
            epoch: self.next,
            seeded: self.seeded,
        }
    }
}

/// What a value [`Storage::set_config_bound`] stores starts with: the key and
/// a zero byte.
fn bound_prefix(key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut prefix = Zeroizing::new(Vec::with_capacity(key.len() + 1));
    prefix.extend_from_slice(key);
    prefix.push(0);
    prefix
}

fn bound_value(key: &[u8], value: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut bound = bound_prefix(key);
    bound.extend_from_slice(value);
    bound
}

/// Marker value stored for a pending delete-tombstone. Only the entry KEY
/// (`"<table>:<hex record id>"`) carries information; the delete is re-published
/// with a fresh `created_at`, so no timestamp needs to persist here.
const TOMBSTONE_MARKER: &[u8] = &[1u8];

/// Split a pending-tombstone entry key (`"<table>:<hex record id>"`) back into
/// `(table, record_id)`. Returns `None` for a malformed key.
fn parse_tombstone_key(raw: &[u8]) -> Option<(String, String)> {
    let s = std::str::from_utf8(raw).ok()?;
    let (table, id) = s.split_once(':')?;
    if table.is_empty() || id.is_empty() {
        return None;
    }
    Some((table.to_string(), id.to_string()))
}

/// SOCKS5 proxy configuration stored in the vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Whether the proxy is enabled.
    pub enabled: bool,
    /// The proxy port (host is always 127.0.0.1).
    pub port: u16,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 9050,
        }
    }
}

/// The largest serialized record a read accepts; writes of secrets are held to
/// it so nothing stored becomes unreadable.
pub const MAX_RECORD_SIZE: u64 = 1024 * 1024;
const MIN_PASSWORD_LEN: usize = 8;
const MAX_PASSWORD_LEN: usize = 4096;

/// A secret record serialized with the same bound reads apply, so a record too
/// large to load back is refused when stored rather than lost.
fn serialize_secret(record: &SecretRecord) -> Result<Vec<u8>> {
    bincode_options().serialize(record).map_err(|e| match *e {
        bincode::ErrorKind::SizeLimit => KeepError::invalid_input(format!(
            "secret too large: a record may be at most {MAX_RECORD_SIZE} bytes"
        )),
        other => KeepError::from(Box::new(other)),
    })
}

pub(crate) fn bincode_options() -> impl Options {
    bincode::options()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(MAX_RECORD_SIZE)
}

const HEADER_MAGIC: &[u8; 8] = b"KEEPVALT";
const HEADER_VERSION: u16 = 1;
const HEADER_SIZE: usize = 256;

struct Argon2Bounds {
    min: u32,
    max: u32,
}

const ARGON2_MEMORY_KIB: Argon2Bounds = Argon2Bounds {
    min: 1024,
    max: 4_194_304,
};
const ARGON2_ITERATIONS: Argon2Bounds = Argon2Bounds { min: 1, max: 20 };
const ARGON2_PARALLELISM: Argon2Bounds = Argon2Bounds { min: 1, max: 64 };

fn validate_argon2_param(value: u32, bounds: &Argon2Bounds, name: &str) -> Result<()> {
    if value < bounds.min || value > bounds.max {
        return Err(KeepError::InvalidInput(format!(
            "argon2 {} parameter: {} (must be {}-{})",
            name, value, bounds.min, bounds.max
        )));
    }
    Ok(())
}

fn validate_password_max_len(password: &str) -> Result<()> {
    if password.len() > MAX_PASSWORD_LEN {
        return Err(KeepError::InvalidInput(
            "password too long (max 4096 bytes)".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_new_password(password: &str) -> Result<()> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(KeepError::InvalidInput(format!(
            "password too short (min {MIN_PASSWORD_LEN} bytes)"
        )));
    }
    validate_password_max_len(password)
}

/// Storage file header containing encryption metadata.
#[repr(C)]
#[derive(Clone)]
pub(crate) struct Header {
    pub(crate) magic: [u8; 8],
    pub(crate) version: u16,
    pub(crate) flags: u16,
    pub(crate) salt: [u8; SALT_SIZE],
    pub(crate) nonce: [u8; 24],
    pub(crate) encrypted_data_key: [u8; 48],
    pub(crate) argon2_memory_kib: u32,
    pub(crate) argon2_iterations: u32,
    pub(crate) argon2_parallelism: u32,
    pub(crate) _padding: [u8; 140],
}

impl Header {
    pub(crate) fn new(params: Argon2Params) -> Result<Self> {
        Ok(Self {
            magic: *HEADER_MAGIC,
            version: HEADER_VERSION,
            flags: 0,
            salt: crypto::try_random_bytes()?,
            nonce: crypto::try_random_bytes()?,
            encrypted_data_key: [0; 48],
            argon2_memory_kib: params.memory_kib,
            argon2_iterations: params.iterations,
            argon2_parallelism: params.parallelism,
            _padding: [0; 140],
        })
    }

    pub(crate) fn argon2_params(&self) -> Argon2Params {
        Argon2Params {
            memory_kib: self.argon2_memory_kib,
            iterations: self.argon2_iterations,
            parallelism: self.argon2_parallelism,
        }
    }

    pub(crate) fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..8].copy_from_slice(&self.magic);
        bytes[8..10].copy_from_slice(&self.version.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.flags.to_le_bytes());
        bytes[12..44].copy_from_slice(&self.salt);
        bytes[44..68].copy_from_slice(&self.nonce);
        bytes[68..116].copy_from_slice(&self.encrypted_data_key);
        bytes[116..120].copy_from_slice(&self.argon2_memory_kib.to_le_bytes());
        bytes[120..124].copy_from_slice(&self.argon2_iterations.to_le_bytes());
        bytes[124..128].copy_from_slice(&self.argon2_parallelism.to_le_bytes());
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8; HEADER_SIZE]) -> Result<Self> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);

        if magic != *HEADER_MAGIC {
            return Err(StorageError::invalid_format("invalid keep file magic").into());
        }

        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version > HEADER_VERSION {
            return Err(StorageError::invalid_format("unsupported version").into());
        }

        let mut salt = [0u8; SALT_SIZE];
        salt.copy_from_slice(&bytes[12..44]);

        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[44..68]);

        let mut encrypted_data_key = [0u8; 48];
        encrypted_data_key.copy_from_slice(&bytes[68..116]);

        let argon2_memory_kib =
            u32::from_le_bytes([bytes[116], bytes[117], bytes[118], bytes[119]]);
        let argon2_iterations =
            u32::from_le_bytes([bytes[120], bytes[121], bytes[122], bytes[123]]);
        let argon2_parallelism =
            u32::from_le_bytes([bytes[124], bytes[125], bytes[126], bytes[127]]);

        validate_argon2_param(argon2_memory_kib, &ARGON2_MEMORY_KIB, "memory")?;
        validate_argon2_param(argon2_iterations, &ARGON2_ITERATIONS, "iterations")?;
        validate_argon2_param(argon2_parallelism, &ARGON2_PARALLELISM, "parallelism")?;

        Ok(Self {
            magic,
            version,
            flags: u16::from_le_bytes([bytes[10], bytes[11]]),
            salt,
            nonce,
            encrypted_data_key,
            argon2_memory_kib,
            argon2_iterations,
            argon2_parallelism,
            _padding: [0; 140],
        })
    }
}

/// Sink for vault-state changes so a node can replicate its redb records to a standby (the
/// keep-state-over-wisp design). keep-web installs an implementation that publishes each change as a
/// Nostr event; keep-core only signals table/record/bytes and never touches the network. `on_record`
/// carries the record's already-encrypted redb bytes -- the exact bytes stored -- so a peer that
/// shares the vault key stores them verbatim. Called from inside the write path, so an implementation
/// MUST NOT block: enqueue and return.
pub trait StatePublisher: Send + Sync {
    /// A record was written: `table` is one of keys/descriptors/relay_configs, `record_id` is its
    /// hex redb key, and `encrypted` is the vault-encrypted bytes as stored.
    fn on_record(&self, table: &str, record_id: &str, encrypted: &[u8]);
    /// A record (`table`, hex `record_id`) was deleted.
    fn on_delete(&self, table: &str, record_id: &str);
}

/// Maximum seconds a replicated event's `created_at` may exceed local wall-clock before it is rejected
/// as a poison attempt. Must exceed the publisher's legitimate future drift (same-second bumps advance
/// `created_at` ~1s each) plus genuine inter-node clock skew, and stay within the NIP-11
/// `created_at_upper_limit` range. Without it, a validly-signed event (which requires the shared cluster
/// key) with `created_at` near `u64::MAX` would freeze a record's high-water-mark forever -- dropping
/// every later update AND its revocation tombstone, across restarts and identity rotation.
const MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Outcome of applying a replicated keep-state event on the standby.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicatedApply {
    /// Applied; the per-d-tag high-water-mark advanced.
    Applied,
    /// Ignored: not strictly newer than the mark already applied (a stale event or replay).
    IgnoredStale,
    /// Rejected: `created_at` is implausibly far in the future (a poison attempt requiring the cluster
    /// key). The mark is NOT advanced, so a legitimate later event still applies.
    RejectedFuture,
}

/// Encrypted persistent storage for keys and FROST shares.
pub struct Storage {
    pub(crate) path: PathBuf,
    pub(crate) header: Header,
    pub(crate) data_key: Option<SecretKey>,
    pub(crate) backend: Option<Box<dyn StorageBackend>>,
    /// Serializes read-modify-write sequences on wallet descriptors so that
    /// e.g. two concurrent `upsert_device_registration` calls cannot drop
    /// one another's updates.
    pub(crate) descriptor_lock: std::sync::Mutex<()>,
    /// Optional replication sink; see [`StatePublisher`]. `RwLock` so keep-web can install it after
    /// construction (via [`Storage::set_state_publisher`]) while storage methods take `&self`.
    pub(crate) state_publisher: std::sync::RwLock<Option<std::sync::Arc<dyn StatePublisher>>>,
    /// The latest time the audit log recorded, in Unix seconds, which a
    /// seeded freeze epoch never goes below; set as the log moves.
    pub(crate) seed_floor: std::sync::atomic::AtomicI64,
}

fn create_storage_dir(path: &Path) -> Result<()> {
    // `try_exists` so a permission error is not silently read as "absent".
    let existed = path.try_exists()?;
    if existed {
        // A pre-existing path is acceptable only if it is a directory holding no
        // vault artifacts, so first-run into a pre-created empty volume (a Docker
        // named volume or a Kubernetes emptyDir) works without ever clobbering an
        // existing vault. A rotation backup with no primary is external
        // corruption that open()'s recovery would delete as stale, so refuse it
        // too rather than provisioning over the sole surviving ciphertext.
        if !path.is_dir() {
            return Err(StorageError::invalid_format(format!(
                "{} exists but is not a directory",
                path.display()
            ))
            .into());
        }
        for artifact in [
            "keep.hdr",
            "keep.db",
            "keep.vault",
            "keep.hdr.backup",
            "keep.db.backup",
        ] {
            if path.join(artifact).try_exists()? {
                return Err(KeepError::AlreadyExists(path.display().to_string()));
            }
        }
    } else {
        fs::create_dir_all(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        if existed {
            // A pre-created volume's ownership is the operator's; tighten to 0700
            // best-effort so first-boot is not blocked by a chmod the service user
            // may not be permitted to make, but warn if it stays loose.
            if let Err(e) = fs::set_permissions(path, perms) {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "could not tighten the pre-existing vault directory to 0700; \
                     ensure it is not group- or world-accessible"
                );
            }
            // Refuse to provision into a directory others can WRITE to: a local
            // user could then delete or swap the vault files. A merely readable
            // directory leaks only filenames, so that stays the warning above.
            let mode = fs::metadata(path)?.permissions().mode() & 0o777;
            if mode & 0o022 != 0 {
                return Err(KeepError::PermissionDenied(format!(
                    "vault directory {} is group/world-writable (mode {mode:o}); \
                     refusing to provision",
                    path.display()
                )));
            }
        } else {
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

/// Write a vault data file with 0o600 perms on Unix. Defense-in-depth: even
/// if the containing 0o700 directory is ever loosened (umask, restore-from-tar,
/// rsync to a less-strict filesystem), the file itself stays owner-readable.
fn write_vault_file_secure(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        std::io::Write::write_all(&mut file, data)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::write(path, data)?;
    Ok(())
}

/// Apply 0o600 perms to an existing file (best-effort). Used to bring
/// pre-existing redb-created files in line with the rest of the vault.
#[cfg(unix)]
fn chmod_secure(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

impl Storage {
    /// Install the replication sink (keep-web). A later call replaces the previous sink.
    pub fn set_state_publisher(&self, publisher: std::sync::Arc<dyn StatePublisher>) {
        if let Ok(mut slot) = self.state_publisher.write() {
            *slot = Some(publisher);
        }
    }

    fn notify_record(&self, table: &str, record_id: &str, encrypted: &[u8]) {
        if let Ok(slot) = self.state_publisher.read() {
            if let Some(p) = slot.as_ref() {
                p.on_record(table, record_id, encrypted);
            }
        }
    }

    fn notify_delete(&self, table: &str, record_id: &str) {
        if let Ok(slot) = self.state_publisher.read() {
            if let Some(p) = slot.as_ref() {
                p.on_delete(table, record_id);
            }
        }
    }

    /// Apply a record replicated from a peer (the keep-state consumer / standby side). Stores the
    /// already-vault-encrypted `encrypted` bytes verbatim under `table`, keyed by hex `record_id` --
    /// the standby shares the vault key, so it later decrypts them like its own. Never notifies the
    /// publisher, so a consumed record is not echoed back to the relay. Rejects any table but the three
    /// replicated ones, so a hostile or buggy peer cannot write `shares` or node-local state.
    /// `created_at` is the replicated event's signed timestamp; the record is applied only if it is
    /// strictly newer than the highest already applied for this d-tag (rollback/replay guard). Returns
    /// `true` if applied, `false` if ignored as stale.
    pub fn apply_replicated_record(
        &self,
        table: &str,
        record_id: &str,
        encrypted: &[u8],
        created_at: u64,
        now: u64,
    ) -> Result<ReplicatedApply> {
        let (table_name, key) = Self::replicated_key(table, record_id)?;
        // Reject an implausibly future-dated event before it can advance the mark. `created_at` is
        // signed (a relay cannot forge it), but a holder of the shared cluster key could otherwise stamp
        // a mark near u64::MAX and permanently freeze this record; the mark is left untouched so a
        // legitimate later event still applies.
        if created_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Ok(ReplicatedApply::RejectedFuture);
        }
        let vkey = Self::state_version_key(table_name, &key);
        if !self.state_version_is_newer(&vkey, created_at)? {
            return Ok(ReplicatedApply::IgnoredStale);
        }
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        // Write the data row and advance the high-water-mark in ONE atomic transaction: if these were
        // two writes a crash between them would strand the mark BEHIND the data, and an untrusted relay
        // could then replay an intermediate validly-signed version to roll the record back.
        let ts = created_at.to_be_bytes();
        backend.write_atomic(&[
            AtomicOp {
                table: table_name,
                key: &key,
                value: Some(encrypted),
            },
            AtomicOp {
                table: STATE_VERSIONS_TABLE,
                key: &vkey,
                value: Some(&ts),
            },
        ])?;
        Ok(ReplicatedApply::Applied)
    }

    /// Apply a replicated delete (tombstone) from a peer. Never notifies the publisher. Same rollback +
    /// future-bound guards as `apply_replicated_record`.
    pub fn apply_replicated_delete(
        &self,
        table: &str,
        record_id: &str,
        created_at: u64,
        now: u64,
    ) -> Result<ReplicatedApply> {
        let (table_name, key) = Self::replicated_key(table, record_id)?;
        if created_at > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Ok(ReplicatedApply::RejectedFuture);
        }
        let vkey = Self::state_version_key(table_name, &key);
        if !self.state_version_is_newer(&vkey, created_at)? {
            return Ok(ReplicatedApply::IgnoredStale);
        }
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        // Tombstone and mark advance in one atomic transaction; see `apply_replicated_record`.
        let ts = created_at.to_be_bytes();
        backend.write_atomic(&[
            AtomicOp {
                table: table_name,
                key: &key,
                value: None,
            },
            AtomicOp {
                table: STATE_VERSIONS_TABLE,
                key: &vkey,
                value: Some(&ts),
            },
        ])?;
        Ok(ReplicatedApply::Applied)
    }

    /// The rollback-guard high-water-mark key for a replicated record: the backend table name joined to
    /// the DECODED record key bytes (not the hex string), so it can never diverge from the storage row
    /// key for a non-canonically-encoded id. Table names are a fixed allowlist with no `:`, so the join
    /// is unambiguous.
    fn state_version_key(table_name: &str, key: &[u8]) -> Vec<u8> {
        let mut vkey = Vec::with_capacity(table_name.len() + 1 + key.len());
        vkey.extend_from_slice(table_name.as_bytes());
        vkey.push(b':');
        vkey.extend_from_slice(key);
        vkey
    }

    /// keep-state rollback guard (read-only): `true` if `created_at` is strictly newer than the highest
    /// previously applied for this d-tag, `false` if it is stale or a replay and must be ignored.
    /// `created_at` lives in the SIGNED event, so a malicious relay cannot forge a newer one.
    fn state_version_is_newer(&self, vkey: &[u8], created_at: u64) -> Result<bool> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        // Lazily ensure the table exists so a vault created before this guard migrates transparently.
        backend.create_table(STATE_VERSIONS_TABLE)?;
        if let Some(prev) = backend.get(STATE_VERSIONS_TABLE, vkey)? {
            let prev_ts = u64::from_be_bytes(prev.as_slice().try_into().map_err(|_| {
                KeepError::Other("corrupt keep-state version high-water-mark".to_string())
            })?);
            if created_at <= prev_ts {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The persisted keep-state high-water-mark for a single replicated record's d-tag, or `None` if it
    /// has never been applied. A promoted standby seeds its publisher's monotonic floor PER RECORD from
    /// this (not from a global maximum), so a quiet record is not future-dated to the newest record's
    /// timestamp. Uses the same key derivation as the consumer's guard, so it reads exactly the mark that
    /// guard wrote. A corrupt (non-8-byte) entry propagates a decode error.
    pub fn state_version(&self, table: &str, record_id: &str) -> Result<Option<u64>> {
        let (table_name, key) = Self::replicated_key(table, record_id)?;
        let vkey = Self::state_version_key(table_name, &key);
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        // The read path cannot create the table (redb read txns cannot), so ensure it exists first.
        backend.create_table(STATE_VERSIONS_TABLE)?;
        match backend.get(STATE_VERSIONS_TABLE, &vkey)? {
            Some(v) => Ok(Some(u64::from_be_bytes(v.as_slice().try_into().map_err(
                |_| KeepError::Other("corrupt keep-state version high-water-mark".to_string()),
            )?))),
            None => Ok(None),
        }
    }

    /// Resolve a replicated `(table, record_id)` to its backend table and raw key: maps the logical
    /// table name and hex-decodes the id. Descriptor keys are fixed 36-byte `group||version`, and the
    /// listing/lookup path fails closed on any other length, so a malformed descriptor key would poison
    /// `list_descriptors` for the whole vault -- reject it here at the trust boundary.
    fn replicated_key(table: &str, record_id: &str) -> Result<(&'static str, Vec<u8>)> {
        let table_name = Self::replicated_table(table)?;
        let key = hex::decode(record_id)
            .map_err(|e| KeepError::Other(format!("replicated record id not hex: {e}")))?;
        if table_name == DESCRIPTORS_TABLE && key.len() != 36 {
            return Err(KeepError::Other(format!(
                "replicated descriptor key has length {} (expected 36)",
                key.len()
            )));
        }
        Ok((table_name, key))
    }

    /// Map a replicated logical table name (as it appears in the event `d`-tag) to its backend table.
    fn replicated_table(table: &str) -> Result<&'static str> {
        match table {
            "keys" => Ok(KEYS_TABLE),
            "descriptors" => Ok(DESCRIPTORS_TABLE),
            "relay_configs" => Ok(RELAY_CONFIGS_TABLE),
            other => Err(KeepError::Other(format!("table {other} is not replicable"))),
        }
    }

    /// Snapshot every replicable record currently in storage as `(logical table, hex record id, at-rest
    /// encrypted bytes)` -- the same shape the [`StatePublisher`] hook emits for a live write. The
    /// keep-state publisher replays this once at startup so records written BEFORE replication was wired
    /// (which the write-time hook never observed) reach a fresh standby instead of being stranded.
    ///
    /// Reads the raw stored ciphertext (`hex(backend key)` is the record id, the stored value is the
    /// encrypted blob), so it matches the hook byte-for-byte and needs neither decryption nor the data
    /// key. The three logical tables mirror [`replicated_table`].
    pub fn snapshot_replicable_records(&self) -> Result<Vec<(&'static str, String, Vec<u8>)>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let mut out = Vec::new();
        for table in ["keys", "descriptors", "relay_configs"] {
            let backend_table = Self::replicated_table(table)?;
            for (key, encrypted) in backend.list(backend_table)? {
                out.push((table, hex::encode(key), encrypted));
            }
        }
        Ok(out)
    }
    /// Create new storage with the given password.
    pub fn create(path: &Path, password: &str, params: Argon2Params) -> Result<Self> {
        create_storage_dir(path)?;
        let db_path = path.join("keep.db");
        let backend = RedbBackend::create(&db_path)?;
        #[cfg(unix)]
        let _ = chmod_secure(&db_path);
        Self::create_inner(path, password, params, Box::new(backend), None)
    }

    /// Create new storage whose data key is the caller-provided `data_key` rather than a fresh random
    /// one, so every node in a cluster shares one vault key (keep-state replication).
    pub fn create_with_shared_data_key(
        path: &Path,
        password: &str,
        params: Argon2Params,
        data_key: Zeroizing<[u8; crypto::KEY_SIZE]>,
    ) -> Result<Self> {
        create_storage_dir(path)?;
        let db_path = path.join("keep.db");
        let backend = RedbBackend::create(&db_path)?;
        #[cfg(unix)]
        let _ = chmod_secure(&db_path);
        Self::create_inner(path, password, params, Box::new(backend), Some(data_key))
    }

    /// Create new storage with a custom backend.
    pub fn create_with_backend(
        path: &Path,
        password: &str,
        params: Argon2Params,
        backend: Box<dyn StorageBackend>,
    ) -> Result<Self> {
        create_storage_dir(path)?;
        Self::create_inner(path, password, params, backend, None)
    }

    fn create_inner(
        path: &Path,
        password: &str,
        params: Argon2Params,
        backend: Box<dyn StorageBackend>,
        shared_data_key: Option<Zeroizing<[u8; crypto::KEY_SIZE]>>,
    ) -> Result<Self> {
        validate_new_password(password)?;

        let mut header = Header::new(params)?;
        // The data key encrypts every record and is normally random per vault. A cluster can instead
        // seed the SAME data key on every node (keep-state replication), so a standby decrypts records
        // the active shipped: each node still wraps it under its OWN password+salt in its own header.
        // `from_slice` stages the seed in its own zeroizing buffer (and `SecretKey::new` wipes its
        // by-value copy), so no un-zeroized bare `[u8; 32]` of the raw key outlives this call.
        let data_key = match shared_data_key {
            Some(k) => SecretKey::from_slice(k.as_slice())?,
            None => SecretKey::generate()?,
        };
        let master_key = crypto::derive_key(password.as_bytes(), &header.salt, params)?;
        let header_key = crypto::derive_subkey(&master_key, b"keep-header-key")?;

        let data_key_bytes = data_key.decrypt()?;
        let encrypted = crypto::encrypt(&*data_key_bytes, &header_key)?;
        header.nonce.copy_from_slice(&encrypted.nonce);
        header
            .encrypted_data_key
            .copy_from_slice(&encrypted.ciphertext);

        write_vault_file_secure(&path.join("keep.hdr"), &header.to_bytes())?;

        backend.create_table(KEYS_TABLE)?;
        backend.create_table(SHARES_TABLE)?;
        backend.create_table(DESCRIPTORS_TABLE)?;
        backend.create_table(RELAY_CONFIGS_TABLE)?;
        backend.create_table(CONFIG_TABLE)?;
        backend.create_table(HEALTH_STATUS_TABLE)?;
        backend.create_table(SECRETS_TABLE)?;
        backend.create_table(SECRET_SEALS_TABLE)?;
        backend.create_table(AGENT_CREDENTIALS_TABLE)?;
        backend.create_table(AGENT_LEDGERS_TABLE)?;
        backend.create_table(STATE_VERSIONS_TABLE)?;

        Ok(Self {
            path: path.to_path_buf(),
            header,
            data_key: Some(data_key),
            backend: Some(backend),
            descriptor_lock: std::sync::Mutex::new(()),
            state_publisher: std::sync::RwLock::new(None),
            seed_floor: std::sync::atomic::AtomicI64::new(0),
        })
    }

    /// Open existing storage.
    pub fn open(path: &Path) -> Result<Self> {
        // `try_exists` (not `exists`) so a permission error surfaces as an error
        // rather than being misread as "no vault here", which a provisioning
        // caller would treat as a fresh install.
        if !path.try_exists()? {
            return Err(KeepError::NotFound(path.display().to_string()));
        }

        // Reconcile any leftover rotation artifacts (`.hdr.tmp`, `.hdr.backup`,
        // `.db.backup`) before reading the header. Handles the mid-rotation
        // kill gap surfaced by #565's tests: without this, a crash inside
        // `reencrypt_database` for `rotate_data_key` leaves `keep.db` with
        // rows partially rewritten under the new DEK while `keep.hdr` still
        // pins the old DEK, and every list post-open fails. See #662.
        crate::rotation::recover_rotation_artifacts(path);

        let header_path = path.join("keep.hdr");
        // Fund-safety guard: a directory holding vault artifacts (`keep.db`, or the
        // hidden-volume `keep.vault`) but no header must never be reported as an
        // empty path. A caller that provisions on "not found" would otherwise
        // create a fresh vault over existing ciphertext (unrecoverable share loss)
        // or over a hidden volume (breaking deniability). Report it as a distinct
        // corrupt-format error, never `NotFound`, so the two states cannot be
        // conflated regardless of how the header read's IO error maps.
        if !header_path.try_exists()? {
            let has_db = path.join("keep.db").try_exists()?;
            let has_vault = path.join("keep.vault").try_exists()?;
            if has_db || has_vault {
                return Err(StorageError::invalid_format(
                    "vault header (keep.hdr) missing but vault data is present; \
                     refusing to open as an empty path",
                )
                .into());
            }
            // No header and no vault data: an existing but empty vault directory
            // (e.g. a pre-created Docker named volume or Kubernetes emptyDir).
            // Report NotFound so a provisioning caller treats it as a fresh
            // install rather than failing on the header read, which pairs with
            // `create_storage_dir` accepting an existing empty directory.
            return Err(KeepError::NotFound(path.display().to_string()));
        }

        let header_bytes = fs::read(&header_path)?;

        if header_bytes.len() != HEADER_SIZE {
            return Err(StorageError::invalid_format("invalid header size").into());
        }

        let mut bytes = [0u8; HEADER_SIZE];
        bytes.copy_from_slice(&header_bytes);
        let header = Header::from_bytes(&bytes)?;

        Ok(Self {
            path: path.to_path_buf(),
            header,
            data_key: None,
            backend: None,
            descriptor_lock: std::sync::Mutex::new(()),
            state_publisher: std::sync::RwLock::new(None),
            seed_floor: std::sync::atomic::AtomicI64::new(0),
        })
    }

    /// Unlock with the given password.
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        if self.data_key.is_some() && self.backend.is_some() {
            return Ok(());
        }

        self.unlock_inner(password)?;

        let backend = RedbBackend::open(&self.path.join("keep.db")).inspect_err(|_| {
            self.data_key = None;
        })?;
        self.backend = Some(Box::new(backend));
        Ok(())
    }

    /// Unlock with the given password using a custom backend.
    pub fn unlock_with_backend(
        &mut self,
        password: &str,
        backend: Box<dyn StorageBackend>,
    ) -> Result<()> {
        if self.data_key.is_some() {
            return Ok(());
        }

        self.unlock_inner(password)?;
        self.backend = Some(backend);
        Ok(())
    }

    /// Verify a password without changing the unlock state.
    pub fn verify_password(&self, password: &str) -> Result<()> {
        validate_password_max_len(password)?;

        let hmac_key = rate_limit::derive_hmac_key(&self.header.salt);
        let attempt = rate_limit::count_attempt(&self.path, &hmac_key)?;

        let master_key = crypto::derive_key(
            password.as_bytes(),
            &self.header.salt,
            self.header.argon2_params(),
        )?;
        let header_key = crypto::derive_subkey(&master_key, b"keep-header-key")?;
        let encrypted = EncryptedData {
            nonce: self.header.nonce,
            ciphertext: self.header.encrypted_data_key.to_vec(),
        };
        crypto::decrypt(&encrypted, &header_key)?;
        rate_limit::record_success(&self.path, &hmac_key, attempt);
        Ok(())
    }

    /// Check whether `password` decrypts the vault header, WITHOUT touching the
    /// rate limiter, the audit log, the keyring, or the unlock state. Returns
    /// `Ok(true)` if it matches, `Ok(false)` if it is simply the wrong password,
    /// and `Err` only if the check could not be performed (a crypto/KDF error).
    ///
    /// This is a read-only pre-flight primitive, NOT an unlock path. Unlike
    /// [`Self::verify_password`] / [`Self::unlock`] it deliberately bypasses the
    /// rate limiter: it neither consumes a real-unlock attempt (so a pre-flight
    /// check cannot self-inflict a lockout) nor is defeated by an active backoff
    /// (so it cannot be silently skipped when the vault is rate-limited). Because
    /// it does not rate-limit, callers MUST keep it on a local, operator-driven
    /// path (it needs the vault file already, same as an offline attacker) and
    /// MUST NOT expose it as a remote or automated unlock oracle.
    pub(crate) fn password_matches(&self, password: &str) -> Result<bool> {
        validate_password_max_len(password)?;
        let master_key = crypto::derive_key(
            password.as_bytes(),
            &self.header.salt,
            self.header.argon2_params(),
        )?;
        let header_key = crypto::derive_subkey(&master_key, b"keep-header-key")?;
        let encrypted = EncryptedData {
            nonce: self.header.nonce,
            ciphertext: self.header.encrypted_data_key.to_vec(),
        };
        match crypto::decrypt(&encrypted, &header_key) {
            Ok(_) => Ok(true),
            Err(KeepError::DecryptionFailed) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn unlock_inner(&mut self, password: &str) -> Result<()> {
        validate_password_max_len(password)?;

        let hmac_key = rate_limit::derive_hmac_key(&self.header.salt);
        let attempt = rate_limit::count_attempt(&self.path, &hmac_key)?;

        debug!("deriving master key");
        let master_key = crypto::derive_key(
            password.as_bytes(),
            &self.header.salt,
            self.header.argon2_params(),
        )?;

        let header_key = crypto::derive_subkey(&master_key, b"keep-header-key")?;

        let encrypted = EncryptedData {
            nonce: self.header.nonce,
            ciphertext: self.header.encrypted_data_key.to_vec(),
        };

        debug!("decrypting data key");
        let decrypted = crypto::decrypt(&encrypted, &header_key)?;
        let decrypted_bytes = decrypted.as_slice()?;
        self.data_key = Some(SecretKey::from_slice(&decrypted_bytes)?);

        rate_limit::record_success(&self.path, &hmac_key, attempt);
        debug!("storage unlocked");
        Ok(())
    }

    /// Lock and clear keys from memory.
    pub fn lock(&mut self) {
        self.data_key = None;
        self.backend = None;
    }

    /// Drain rate-limit trip events queued by failed unlock attempts on this
    /// vault. The caller is expected to be holding an open audit log so the
    /// trips can be flushed as `RateLimitTripped` entries.
    pub(crate) fn drain_pending_trips(&self) -> Vec<crate::rate_limit::PendingTrip> {
        let hmac_key = crate::rate_limit::derive_hmac_key(&self.header.salt);
        crate::rate_limit::drain_pending_trips(&self.path, &hmac_key)
    }

    /// Returns true if unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.data_key.is_some()
    }

    /// The vault's Argon2id parameters (from the header, readable before unlock).
    /// These are non-secret; callers use them to reproduce an unlock's KDF cost
    /// (e.g. a timing equalizer) without unlocking the vault.
    pub fn argon2_params(&self) -> Argon2Params {
        self.header.argon2_params()
    }

    /// The data encryption key, if unlocked.
    pub fn data_key(&self) -> Option<&SecretKey> {
        self.data_key.as_ref()
    }

    /// Store a key record.
    pub fn store_key(&self, record: &KeyRecord) -> Result<()> {
        debug!(name = %record.name, "storing key");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let serialized = bincode::serialize(record)?;
        let encrypted = crypto::encrypt(&serialized, data_key)?;
        let encrypted_bytes = encrypted.to_bytes();

        backend.put(KEYS_TABLE, &record.id, &encrypted_bytes)?;
        self.notify_record("keys", &hex::encode(record.id), &encrypted_bytes);
        Ok(())
    }

    /// Load a key record.
    pub fn load_key(&self, id: &[u8; 32]) -> Result<KeyRecord> {
        trace!(id = %hex::encode(id), "loading key");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let encrypted_bytes = backend
            .get(KEYS_TABLE, id)?
            .ok_or_else(|| KeepError::KeyNotFound(hex::encode(id)))?;

        let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
        let decrypted = crypto::decrypt(&encrypted, data_key)?;

        let decrypted_bytes = decrypted.as_slice()?;
        Ok(bincode_options().deserialize(&decrypted_bytes)?)
    }

    /// List all stored key records.
    pub fn list_keys(&self) -> Result<Vec<KeyRecord>> {
        trace!("listing keys");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let entries = backend.list(KEYS_TABLE)?;
        let mut records = Vec::new();

        for (_, encrypted_bytes) in entries {
            let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
            let decrypted = crypto::decrypt(&encrypted, data_key)?;
            let decrypted_bytes = decrypted.as_slice()?;
            records.push(bincode_options().deserialize(&decrypted_bytes)?);
        }

        Ok(records)
    }

    /// Atomically remove a replicable row AND persist a delete-tombstone intent,
    /// so a crash after the row is gone but before the delete is replicated
    /// cannot leave a revoked record live on a standby. `logical_table` is the
    /// replication table name (`"keys"`/`"descriptors"`/`"relay_configs"`),
    /// `backend_table` the physical redb table. Returns whether the row existed;
    /// the caller emits `notify_delete` on `true`.
    fn delete_replicable(
        &self,
        logical_table: &str,
        backend_table: &str,
        key: &[u8],
    ) -> Result<bool> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        if backend.get(backend_table, key)?.is_none() {
            return Ok(false);
        }
        let tombstone_key = format!("{logical_table}:{}", hex::encode(key));
        // Row removal and tombstone persist commit together; the two ops target
        // distinct tables as `write_atomic` requires.
        backend.write_atomic(&[
            AtomicOp {
                table: backend_table,
                key,
                value: None,
            },
            AtomicOp {
                table: PENDING_TOMBSTONES_TABLE,
                key: tombstone_key.as_bytes(),
                value: Some(TOMBSTONE_MARKER),
            },
        ])?;
        Ok(true)
    }

    /// Every undelivered delete-tombstone, as `(logical_table, hex record id)`.
    /// A fresh publisher seeds these as pending deletes so a revoked record that
    /// was removed but never published still reaches standbys. Tolerates the
    /// table not yet existing (no delete has ever been persisted).
    pub fn pending_tombstones(&self) -> Result<Vec<(String, String)>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend.create_table(PENDING_TOMBSTONES_TABLE)?;
        Ok(backend
            .list(PENDING_TOMBSTONES_TABLE)?
            .into_iter()
            .filter_map(|(k, _)| parse_tombstone_key(&k))
            .collect())
    }

    /// Clear a delete-tombstone once its delete has been accepted by a relay, so
    /// the outbox does not grow without bound or re-publish an already-delivered
    /// delete on the next restart.
    pub fn clear_pending_tombstone(&self, logical_table: &str, record_id: &str) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let tombstone_key = format!("{logical_table}:{record_id}");
        backend.delete(PENDING_TOMBSTONES_TABLE, tombstone_key.as_bytes())?;
        Ok(())
    }

    /// Delete a key record.
    pub fn delete_key(&self, id: &[u8; 32]) -> Result<()> {
        debug!(id = %hex::encode(id), "deleting key");
        if self.delete_replicable("keys", KEYS_TABLE, id)? {
            self.notify_delete("keys", &hex::encode(id));
            Ok(())
        } else {
            Err(KeepError::KeyNotFound(hex::encode(id)))
        }
    }

    /// Store (insert or overwrite) an arbitrary-secret record, keyed by its
    /// random `id`. The whole record -- name, kind, AND plaintext value -- is
    /// bincode-serialized then encrypted under the vault data key, so nothing is
    /// on disk in the clear and the entry title is protected too. Unlike
    /// `store_key` this never notifies the replication sink: secrets are not
    /// replicable (see [`Self::replicated_table`]).
    pub fn store_secret(&self, record: &SecretRecord) -> Result<()> {
        debug!(id = %hex::encode(record.id), "storing secret");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let serialized = Zeroizing::new(serialize_secret(record)?);
        let encrypted = crypto::encrypt(&serialized, data_key)?;
        let encrypted_bytes = encrypted.to_bytes();
        // A seal row is what marks a secret's `value` as DEK-ciphertext. Overwriting
        // an id that was previously threshold-sealed via this plain path must clear
        // that stale seal atomically, else the new plaintext `value` would be misread
        // as ciphertext and `reveal_sealed_secret` would fail. Deleting an absent
        // seal row (the common case) is a no-op.
        backend.write_atomic(&[
            AtomicOp {
                table: SECRETS_TABLE,
                key: &record.id,
                value: Some(&encrypted_bytes),
            },
            AtomicOp {
                table: SECRET_SEALS_TABLE,
                key: &record.id,
                value: None,
            },
        ])?;
        Ok(())
    }

    /// Load a secret record by its 32-byte `id`.
    pub fn load_secret(&self, id: &[u8; 32]) -> Result<SecretRecord> {
        trace!(id = %hex::encode(id), "loading secret");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let encrypted_bytes = backend
            .get(SECRETS_TABLE, id)?
            .ok_or_else(|| KeepError::NotFound(hex::encode(id)))?;
        let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
        let decrypted = crypto::decrypt(&encrypted, data_key)?;
        let decrypted_bytes = decrypted.as_slice()?;
        Ok(bincode_options().deserialize(&decrypted_bytes)?)
    }

    /// List all stored secret records. O(n) full decrypt, matching `list_keys`;
    /// fine for the modest counts a first-pass secret store holds.
    pub fn list_secrets(&self) -> Result<Vec<SecretRecord>> {
        trace!("listing secrets");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let entries = backend.list(SECRETS_TABLE)?;
        let mut records = Vec::with_capacity(entries.len());
        for (_, encrypted_bytes) in entries {
            let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
            let decrypted = crypto::decrypt(&encrypted, data_key)?;
            let decrypted_bytes = decrypted.as_slice()?;
            records.push(bincode_options().deserialize(&decrypted_bytes)?);
        }
        Ok(records)
    }

    /// Store a secret whose VALUE is sealed behind a t-of-n OPRF quorum. The
    /// record's `value` must already be the DEK-ciphertext produced by
    /// [`crate::secret::seal_value`]; `seal` is its matching wrapped DEK + OPRF
    /// params. The record (name/kind/DEK-ciphertext) and the seal are each
    /// encrypted under the vault data key and written in ONE atomic transaction,
    /// so a crash can never leave a sealed value without its wrapped DEK (which
    /// would make the value permanently undecryptable). Like `store_secret`, it
    /// never notifies the replication sink: secrets are not replicable.
    pub fn store_sealed_secret(&self, record: &SecretRecord, seal: &ThresholdSeal) -> Result<()> {
        debug!(id = %hex::encode(record.id), "storing sealed secret");
        // The seal's OPRF label MUST be the record's own id: it is the quorum's
        // domain-separation input and is bound as AAD. Rejecting a mismatch at this
        // boundary (which also guards backup restore) prevents an identity-confused
        // or unrecoverable sealed record from ever being persisted.
        if seal.oprf_id != hex::encode(record.id) {
            return Err(KeepError::invalid_input(
                "threshold seal OPRF id does not match secret id",
            ));
        }
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let rec_serialized = Zeroizing::new(serialize_secret(record)?);
        let rec_encrypted = crypto::encrypt(&rec_serialized, data_key)?.to_bytes();
        let seal_serialized = Zeroizing::new(bincode::serialize(seal)?);
        let seal_encrypted = crypto::encrypt(&seal_serialized, data_key)?.to_bytes();

        backend.write_atomic(&[
            AtomicOp {
                table: SECRETS_TABLE,
                key: &record.id,
                value: Some(&rec_encrypted),
            },
            AtomicOp {
                table: SECRET_SEALS_TABLE,
                key: &record.id,
                value: Some(&seal_encrypted),
            },
        ])?;
        Ok(())
    }

    /// Load the [`ThresholdSeal`] for a secret `id`, or `None` when the secret is
    /// not threshold-sealed (an ordinary plaintext-value secret). The presence of
    /// a seal is what marks a secret as threshold-gated; its `value` is then the
    /// DEK-ciphertext rather than plaintext.
    pub fn load_secret_seal(&self, id: &[u8; 32]) -> Result<Option<ThresholdSeal>> {
        trace!(id = %hex::encode(id), "loading secret seal");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let Some(encrypted_bytes) = backend.get(SECRET_SEALS_TABLE, id)? else {
            return Ok(None);
        };
        let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
        let decrypted = crypto::decrypt(&encrypted, data_key)?;
        let decrypted_bytes = decrypted.as_slice()?;
        Ok(Some(bincode_options().deserialize(&decrypted_bytes)?))
    }

    /// Delete a secret record by `id`, along with its threshold seal if it has
    /// one, in a single atomic transaction. Errors if no such secret exists.
    pub fn delete_secret(&self, id: &[u8; 32]) -> Result<()> {
        debug!(id = %hex::encode(id), "deleting secret");
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        // The secret row must exist; the seal is optional, so gate on the record.
        if backend.get(SECRETS_TABLE, id)?.is_none() {
            return Err(KeepError::NotFound(hex::encode(id)));
        }
        backend.write_atomic(&[
            AtomicOp {
                table: SECRETS_TABLE,
                key: id,
                value: None,
            },
            AtomicOp {
                table: SECRET_SEALS_TABLE,
                key: id,
                value: None,
            },
        ])?;
        Ok(())
    }

    fn encrypt_value(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        Ok(crypto::encrypt(plaintext, data_key)?.to_bytes())
    }

    fn decrypt_value(&self, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let encrypted = EncryptedData::from_bytes(stored)?;
        crypto::decrypt(&encrypted, data_key)?.as_slice()
    }

    /// Decrypt an agent credential row, refusing one whose id is not its key so
    /// a row copied under another key is not taken for that credential.
    fn decode_agent_credential(&self, key: &[u8], stored: &[u8]) -> Result<AgentCredential> {
        let credential: AgentCredential =
            bincode_options().deserialize(&self.decrypt_value(stored)?)?;
        if credential.id.as_slice() != key {
            return Err(StorageError::corrupted(format!(
                "agent credential {} stored under another id",
                credential.id_hex()
            ))
            .into());
        }
        Ok(credential)
    }

    fn put_agent_credential(&self, credential: &AgentCredential) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let serialized = Zeroizing::new(bincode_options().serialize(credential)?);
        let encrypted = self.encrypt_value(&serialized)?;
        backend.put(AGENT_CREDENTIALS_TABLE, &credential.id, &encrypted)
    }

    /// Store a newly issued agent credential, encrypted under the data key. An
    /// existing id is refused, as is a new credential once
    /// [`MAX_AGENT_CREDENTIALS`] are stored.
    pub(crate) fn insert_agent_credential(&self, credential: &AgentCredential) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        if backend
            .get(AGENT_CREDENTIALS_TABLE, &credential.id)?
            .is_some()
        {
            return Err(KeepError::AlreadyExists(credential.id_hex()));
        }
        if backend.list(AGENT_CREDENTIALS_TABLE)?.len() >= MAX_AGENT_CREDENTIALS {
            return Err(KeepError::invalid_input(format!(
                "a vault holds at most {MAX_AGENT_CREDENTIALS} agent credentials; delete a revoked one first"
            )));
        }
        self.put_agent_credential(credential)
    }

    /// Replace a stored agent credential, which may only revoke, freeze,
    /// unfreeze or shorten it (see `AgentCredential::check_replaces`).
    pub(crate) fn update_agent_credential(&self, credential: &AgentCredential) -> Result<()> {
        let existing = self
            .load_agent_credential(&credential.id)?
            .ok_or_else(|| KeepError::NotFound(credential.id_hex()))?;
        credential.check_replaces(&existing)?;
        self.put_agent_credential(credential)
    }

    /// The agent credential with `id`, if any.
    pub fn load_agent_credential(&self, id: &[u8; 16]) -> Result<Option<AgentCredential>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend
            .get(AGENT_CREDENTIALS_TABLE, id)?
            .map(|stored| self.decode_agent_credential(id, &stored))
            .transpose()
    }

    /// The id of every stored agent credential, read from the row keys alone.
    pub fn agent_credential_ids(&self) -> Result<Vec<[u8; 16]>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend
            .list(AGENT_CREDENTIALS_TABLE)?
            .into_iter()
            .map(|(key, _)| {
                key.try_into().map_err(|_| {
                    StorageError::corrupted("agent credential key is not 16 bytes").into()
                })
            })
            .collect()
    }

    /// Every stored agent credential.
    pub fn list_agent_credentials(&self) -> Result<Vec<AgentCredential>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend
            .list(AGENT_CREDENTIALS_TABLE)?
            .iter()
            .map(|(key, stored)| self.decode_agent_credential(key, stored))
            .collect()
    }

    /// Delete an agent credential and its ledger in one transaction. Errors if
    /// neither exists; a ledger left without its credential is removed too.
    /// Delete agent credential `id` and its ledger. Deleting a frozen
    /// credential clears its freeze, so it also moves the freeze epoch on by
    /// one and stores the agent ledgers `ledgers`, in the same write, refused
    /// when `expect_epoch` is given and is not the current epoch. Returns the
    /// new epoch when it moved.
    pub fn delete_agent_credential(
        &self,
        id: &[u8; 16],
        expect_epoch: Option<u64>,
        ledgers: &[(&[u8], &[u8])],
    ) -> Result<Option<EpochMoved>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let row = backend.get(AGENT_CREDENTIALS_TABLE, id)?;
        if row.is_none() && backend.get(AGENT_LEDGERS_TABLE, id)?.is_none() {
            return Err(KeepError::NotFound(hex::encode(id)));
        }
        let mut ops = vec![
            AtomicOp {
                table: AGENT_CREDENTIALS_TABLE,
                key: id,
                value: None,
            },
            AtomicOp {
                table: AGENT_LEDGERS_TABLE,
                key: id,
                value: None,
            },
        ];
        // A row that cannot be read may have been frozen, so deleting it
        // clears a freeze as far as anyone can tell; it is never refused,
        // since deleting it is how the owner gets rid of it.
        let frozen = row.is_some_and(|row| match self.decode_agent_credential(id, &row) {
            Ok(credential) => credential.frozen,
            Err(e) => {
                tracing::warn!(error = %e, "deleting an agent credential that cannot be read; taking it for frozen");
                true
            }
        });
        if !frozen {
            backend.write_atomic(&ops)?;
            return Ok(None);
        }
        let moved = self.epoch_write(true, expect_epoch, ledgers)?;
        ops.extend(moved.ops(ledgers));
        backend.write_atomic(&ops)?;
        Ok(Some(moved.result()))
    }

    /// The serialized agent ledger stored under `key`, if any.
    pub fn load_agent_ledger(&self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend
            .get(AGENT_LEDGERS_TABLE, key)?
            .map(|stored| self.decrypt_value(&stored))
            .transpose()
    }

    /// Read the ledgers stored under `keys`, let `update` replace them, and
    /// store every replacement in one durable transaction, so a spend is never
    /// counted in one ledger and missing from another. Nothing is written if
    /// `update` fails. The caller holds `&mut Keep` across the whole update, so
    /// no other update interleaves.
    pub(crate) fn update_agent_ledgers<F>(&self, keys: &[&[u8]], update: F) -> Result<()>
    where
        F: FnOnce(&[Option<Zeroizing<Vec<u8>>>]) -> Result<Vec<Vec<u8>>>,
    {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let distinct: std::collections::HashSet<&[u8]> = keys.iter().copied().collect();
        if distinct.len() != keys.len() {
            return Err(KeepError::invalid_input(
                "an agent ledger update names each ledger once",
            ));
        }
        let current = keys
            .iter()
            .map(|key| self.load_agent_ledger(key))
            .collect::<Result<Vec<_>>>()?;
        let replaced = update(&current)?;
        if replaced.len() != keys.len() {
            return Err(KeepError::invalid_input(
                "an agent ledger update must return one ledger per key",
            ));
        }
        let encrypted = replaced
            .iter()
            .map(|ledger| self.encrypt_value(ledger))
            .collect::<Result<Vec<_>>>()?;
        let ops: Vec<AtomicOp<'_>> = keys
            .iter()
            .zip(&encrypted)
            .map(|(key, value)| AtomicOp {
                table: AGENT_LEDGERS_TABLE,
                key,
                value: Some(value),
            })
            .collect();
        backend.write_atomic(&ops)
    }

    /// The storage directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Get the current schema version.
    pub fn schema_version(&self) -> Result<u32> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend.schema_version()
    }

    /// Check if migrations are needed.
    pub fn needs_migration(&self) -> Result<bool> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend.needs_migration()
    }

    /// Run pending migrations.
    pub fn run_migrations(&self) -> Result<crate::migration::MigrationResult> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        backend.run_migrations()
    }

    /// Store a FROST share.
    pub fn store_share(&self, share: &StoredShare) -> Result<()> {
        debug!(name = %share.metadata.name, "storing FROST share");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let serialized = serialize_stored_share(share)?;
        let encrypted = crypto::encrypt(&serialized, data_key)?;
        let encrypted_bytes = encrypted.to_bytes();

        let id = share_id(&share.metadata.group_pubkey, share.metadata.identifier);
        backend.put(SHARES_TABLE, &id, &encrypted_bytes)?;

        Ok(())
    }

    /// Store multiple FROST shares atomically.
    pub fn store_shares_atomic(&self, shares: &[StoredShare]) -> Result<()> {
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let mut entries_data: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(shares.len());
        for share in shares {
            let serialized = serialize_stored_share(share)?;
            let encrypted = crypto::encrypt(&serialized, data_key)?;
            let id = share_id(&share.metadata.group_pubkey, share.metadata.identifier);
            entries_data.push((id.to_vec(), encrypted.to_bytes()));
        }

        let entries_refs: Vec<(&[u8], &[u8])> = entries_data
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();

        backend.put_batch(SHARES_TABLE, &entries_refs)
    }

    /// List all stored FROST shares.
    pub fn list_shares(&self) -> Result<Vec<StoredShare>> {
        trace!("listing FROST shares");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let entries = backend.list(SHARES_TABLE)?;
        let mut shares = Vec::new();

        for (_, encrypted_bytes) in entries {
            let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
            let decrypted = crypto::decrypt(&encrypted, data_key)?;
            let decrypted_bytes = decrypted.as_slice()?;
            shares.push(deserialize_stored_share(&decrypted_bytes)?);
        }

        Ok(shares)
    }

    /// Delete a FROST share.
    pub fn delete_share(&self, group_pubkey: &[u8; 32], identifier: u16) -> Result<()> {
        debug!(id = identifier, "deleting FROST share");
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let id = share_id(group_pubkey, identifier);
        if backend.delete(SHARES_TABLE, &id)? {
            Ok(())
        } else {
            Err(KeepError::KeyNotFound(format!(
                "share {identifier} not found"
            )))
        }
    }

    /// Store a wallet descriptor. The storage key is
    /// `group_pubkey || version_be(version)` so multiple versions for the
    /// same group can coexist; replacing an existing version is a no-op
    /// upsert against the same key.
    pub fn store_descriptor(&self, descriptor: &WalletDescriptor) -> Result<()> {
        debug!(
            group = %hex::encode(descriptor.group_pubkey),
            version = descriptor.version,
            "storing wallet descriptor"
        );
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let serialized = Zeroizing::new(
            serde_json::to_vec(descriptor)
                .map_err(|e| KeepError::Other(format!("json serialization failed: {e}")))?,
        );
        let encrypted = crypto::encrypt(&serialized, data_key)?;
        let encrypted_bytes = encrypted.to_bytes();

        let key = descriptor_storage_key(&descriptor.group_pubkey, descriptor.version);
        backend.put(DESCRIPTORS_TABLE, &key, &encrypted_bytes)?;
        self.notify_record("descriptors", &hex::encode(key), &encrypted_bytes);
        Ok(())
    }

    /// Get the latest-version wallet descriptor for a group public key.
    /// Returns `None` if no descriptor is stored for the group.
    ///
    /// Only one row is decrypted (the highest-versioned one) regardless of
    /// how many versions exist for the group. The latest version is
    /// determined by the trailing 4 big-endian bytes of the key, so the
    /// payload only needs to be touched once we know which row to read.
    pub fn get_descriptor(&self, group_pubkey: &[u8; 32]) -> Result<Option<WalletDescriptor>> {
        trace!(group = %hex::encode(group_pubkey), "loading latest wallet descriptor");
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let keys = backend.list_keys_with_prefix(DESCRIPTORS_TABLE, group_pubkey.as_slice())?;
        let mut latest_version: Option<u32> = None;
        for k in &keys {
            let version = require_versioned_descriptor_key(k)?;
            if latest_version.is_none_or(|cur| version > cur) {
                latest_version = Some(version);
            }
        }
        match latest_version {
            Some(v) => self.get_descriptor_version(group_pubkey, v),
            None => Ok(None),
        }
    }

    /// Get a specific version of the wallet descriptor for a group.
    pub fn get_descriptor_version(
        &self,
        group_pubkey: &[u8; 32],
        version: u32,
    ) -> Result<Option<WalletDescriptor>> {
        trace!(
            group = %hex::encode(group_pubkey),
            version,
            "loading wallet descriptor version"
        );
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let key = descriptor_storage_key(group_pubkey, version);
        let Some(encrypted_bytes) = backend.get(DESCRIPTORS_TABLE, &key)? else {
            return Ok(None);
        };

        let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
        let decrypted = crypto::decrypt(&encrypted, data_key)?;
        let decrypted_bytes = decrypted.as_slice()?;
        let descriptor: WalletDescriptor = serde_json::from_slice(&decrypted_bytes)
            .map_err(|e| KeepError::Other(format!("json deserialization failed: {e}")))?;
        Ok(Some(descriptor))
    }

    /// List the latest-version wallet descriptor for every group. Older
    /// versions are not returned; use [`list_all_descriptor_versions`] when
    /// every row is required (e.g. backup, rotation).
    ///
    /// [`list_all_descriptor_versions`]: Self::list_all_descriptor_versions
    pub fn list_descriptors(&self) -> Result<Vec<WalletDescriptor>> {
        trace!("listing latest wallet descriptors (one per group)");
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let keys = backend.list_keys_with_prefix(DESCRIPTORS_TABLE, &[])?;
        // Pick the highest-versioned key per group from the trailing 4 BE
        // bytes of each row key, then decrypt only those rows.
        let mut latest: std::collections::HashMap<[u8; 32], u32> = std::collections::HashMap::new();
        for key in &keys {
            // Mirror `get_descriptor`: fail closed on unexpected key lengths
            // rather than silently hiding a group whose row survived an
            // incomplete v4->v5 migration.
            let version = require_versioned_descriptor_key(key)?;
            let mut group = [0u8; 32];
            group.copy_from_slice(&key[..32]);
            latest
                .entry(group)
                .and_modify(|cur| {
                    if version > *cur {
                        *cur = version;
                    }
                })
                .or_insert(version);
        }
        let mut descriptors = Vec::with_capacity(latest.len());
        for (group, version) in latest {
            if let Some(desc) = self.get_descriptor_version(&group, version)? {
                descriptors.push(desc);
            }
        }
        Ok(descriptors)
    }

    /// List every stored wallet descriptor row across all groups and
    /// versions. Decrypts every row; prefer [`list_descriptors`] when only the
    /// latest version per group is needed.
    ///
    /// [`list_descriptors`]: Self::list_descriptors
    pub fn list_all_descriptor_versions(&self) -> Result<Vec<WalletDescriptor>> {
        trace!("listing all wallet descriptor versions");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let entries = backend.list(DESCRIPTORS_TABLE)?;
        let mut descriptors = Vec::new();

        for (_, encrypted_bytes) in entries {
            let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
            let decrypted = crypto::decrypt(&encrypted, data_key)?;
            let decrypted_bytes = decrypted.as_slice()?;
            let descriptor: WalletDescriptor = serde_json::from_slice(&decrypted_bytes)
                .map_err(|e| KeepError::Other(format!("json deserialization failed: {e}")))?;
            descriptors.push(descriptor);
        }

        Ok(descriptors)
    }

    /// List all stored descriptor versions for a single group public key,
    /// sorted ascending by version. Decrypts only rows whose key prefix
    /// matches the group, avoiding a full-table scan.
    pub fn list_descriptors_for_group(
        &self,
        group_pubkey: &[u8; 32],
    ) -> Result<Vec<WalletDescriptor>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let keys = backend.list_keys_with_prefix(DESCRIPTORS_TABLE, group_pubkey.as_slice())?;
        let mut versions: Vec<u32> = keys
            .iter()
            .filter_map(|k| parse_versioned_descriptor_key(k, group_pubkey, "list"))
            .collect();
        versions.sort_unstable();

        let mut out = Vec::with_capacity(versions.len());
        for v in versions {
            if let Some(d) = self.get_descriptor_version(group_pubkey, v)? {
                out.push(d);
            }
        }
        Ok(out)
    }

    /// Atomically insert or update a device registration on the latest
    /// descriptor for the given group. Serialized under `descriptor_lock` so
    /// concurrent callers cannot lose each other's updates across the
    /// read-modify-write.
    ///
    /// Only the latest version row is mutated: registrations on superseded
    /// descriptor versions are not reachable through this path. This matches
    /// the protocol's "latest descriptor is authoritative" invariant. No
    /// other path iterates `list_descriptors` and re-stores entries, so older
    /// versions remain frozen at the registrations they captured at the time
    /// of the corresponding descriptor finalization.
    pub fn upsert_device_registration(
        &self,
        group_pubkey: &[u8; 32],
        registration: crate::wallet::DeviceRegistration,
    ) -> Result<()> {
        let _guard = self
            .descriptor_lock
            .lock()
            .map_err(|_| StorageError::database("descriptor lock poisoned"))?;
        let mut descriptor = self.get_descriptor(group_pubkey)?.ok_or_else(|| {
            KeepError::KeyNotFound(format!(
                "wallet descriptor for group {} not found",
                hex::encode(group_pubkey)
            ))
        })?;
        descriptor.upsert_device_registration(registration);
        self.store_descriptor(&descriptor)
    }

    /// Delete every stored version of the wallet descriptor for a group.
    /// All version rows are removed, each with a persisted delete-tombstone, in
    /// one atomic transaction; on backends that implement `write_atomic`
    /// atomically (redb does) a crash mid-delete cannot leave a partial set
    /// behind, nor a deleted version without its replication tombstone.
    pub fn delete_descriptor(&self, group_pubkey: &[u8; 32]) -> Result<()> {
        debug!(group = %hex::encode(group_pubkey), "deleting wallet descriptor (all versions)");
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let keys = backend.list_keys_with_prefix(DESCRIPTORS_TABLE, group_pubkey.as_slice())?;
        // Delete every row under the group prefix regardless of key length:
        // skipping a stray legacy 32-byte row here would leave it behind
        // forever and make subsequent reads inconsistent. The v4->v5
        // migration is expected to have rewritten such rows, so the only way
        // we observe one is partial migration; the safest action is to drop
        // it along with the versioned rows.
        if keys.is_empty() {
            return Err(KeepError::KeyNotFound(format!(
                "wallet descriptor for group {} not found",
                hex::encode(group_pubkey)
            )));
        }

        // Remove every version row and persist a delete-tombstone for each in a
        // single atomic transaction, so a crash cannot leave a revoked
        // descriptor live on a standby that never observed the delete.
        let tombstone_keys: Vec<String> = keys
            .iter()
            .map(|k| format!("descriptors:{}", hex::encode(k)))
            .collect();
        let mut ops: Vec<AtomicOp> = Vec::with_capacity(keys.len() * 2);
        for (k, tk) in keys.iter().zip(&tombstone_keys) {
            ops.push(AtomicOp {
                table: DESCRIPTORS_TABLE,
                key: k,
                value: None,
            });
            ops.push(AtomicOp {
                table: PENDING_TOMBSTONES_TABLE,
                key: tk.as_bytes(),
                value: Some(TOMBSTONE_MARKER),
            });
        }
        backend.write_atomic(&ops)?;
        for k in &keys {
            self.notify_delete("descriptors", &hex::encode(k));
        }
        Ok(())
    }

    /// Delete a single version of a wallet descriptor for a group.
    pub fn delete_descriptor_version(&self, group_pubkey: &[u8; 32], version: u32) -> Result<()> {
        let key = descriptor_storage_key(group_pubkey, version);
        if self.delete_replicable("descriptors", DESCRIPTORS_TABLE, &key)? {
            self.notify_delete("descriptors", &hex::encode(key));
            Ok(())
        } else {
            Err(KeepError::KeyNotFound(format!(
                "wallet descriptor for group {} version {} not found",
                hex::encode(group_pubkey),
                version
            )))
        }
    }

    /// Store a relay configuration.
    pub fn store_relay_config(&self, config: &RelayConfig) -> Result<()> {
        debug!(group = %hex::encode(config.group_pubkey), "storing relay config");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let normalized = config.clone().normalize()?;
        let encrypted_bytes = relay::encode_relay_config(&normalized, data_key)?;
        backend.put(
            RELAY_CONFIGS_TABLE,
            &normalized.group_pubkey,
            &encrypted_bytes,
        )?;
        self.notify_record(
            "relay_configs",
            &hex::encode(normalized.group_pubkey),
            &encrypted_bytes,
        );
        Ok(())
    }

    /// Get a relay configuration by group public key.
    pub fn get_relay_config(&self, group_pubkey: &[u8; 32]) -> Result<Option<RelayConfig>> {
        trace!(group = %hex::encode(group_pubkey), "loading relay config");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let Some(encrypted_bytes) = backend.get(RELAY_CONFIGS_TABLE, group_pubkey)? else {
            return Ok(None);
        };

        Ok(Some(relay::decode_relay_config(
            &encrypted_bytes,
            data_key,
        )?))
    }

    /// List all stored relay configurations.
    pub fn list_relay_configs(&self) -> Result<Vec<RelayConfig>> {
        trace!("listing relay configs");
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let entries = backend.list(RELAY_CONFIGS_TABLE)?;
        let mut configs = Vec::new();

        for (_, encrypted_bytes) in entries {
            configs.push(relay::decode_relay_config(&encrypted_bytes, data_key)?);
        }

        Ok(configs)
    }

    /// Delete a relay configuration.
    pub fn delete_relay_config(&self, group_pubkey: &[u8; 32]) -> Result<()> {
        debug!(group = %hex::encode(group_pubkey), "deleting relay config");
        if self.delete_replicable("relay_configs", RELAY_CONFIGS_TABLE, group_pubkey)? {
            self.notify_delete("relay_configs", &hex::encode(group_pubkey));
            Ok(())
        } else {
            Err(KeepError::KeyNotFound(format!(
                "relay config for group {} not found",
                hex::encode(group_pubkey)
            )))
        }
    }

    fn get_config_flag(&self, key: &[u8]) -> Result<bool> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let Some(stored) = backend.get(CONFIG_TABLE, key)? else {
            return Ok(false);
        };
        Ok(self.decrypt_value(&stored)?.first().copied() == Some(1))
    }

    fn set_config_flag(&self, key: &[u8], value: bool) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let encrypted = self.encrypt_value(&[u8::from(value)])?;
        backend.put(CONFIG_TABLE, key, &encrypted)
    }

    /// The decrypted config value stored under `key`, if any.
    #[cfg(test)]
    pub(crate) fn get_config_bytes(&self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        match backend.get(CONFIG_TABLE, key)? {
            Some(stored) => Ok(Some(self.decrypt_value(&stored)?)),
            None => Ok(None),
        }
    }

    /// Store `value` encrypted under the config `key`.
    pub(crate) fn set_config_bytes(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let encrypted = self.encrypt_value(value)?;
        backend.put(CONFIG_TABLE, key, &encrypted)
    }

    /// The config value stored under `key` with [`Storage::set_config_bound`],
    /// if any. A value stored under another key, or without its key, is
    /// refused as corrupted.
    pub(crate) fn get_config_bound(&self, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.config_row(key)?
            .map(|stored| self.open_config_bound(key, &stored))
            .transpose()
    }

    /// The config row `key` as stored, encrypted; an error is a failure to
    /// read the database.
    pub(crate) fn config_row(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.backend
            .as_ref()
            .ok_or(KeepError::Locked)?
            .get(CONFIG_TABLE, key)
    }

    /// Decrypt `stored`, a row [`Storage::set_config_bound`] wrote under
    /// `key`, refusing one written under another key.
    pub(crate) fn open_config_bound(
        &self,
        key: &[u8],
        stored: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let stored = self.decrypt_value(stored)?;
        let prefix = bound_prefix(key);
        match stored.strip_prefix(prefix.as_slice()) {
            Some(value) => Ok(Zeroizing::new(value.to_vec())),
            None => Err(StorageError::corrupted(format!(
                "config {} holds a value stored under another key",
                String::from_utf8_lossy(key)
            ))
            .into()),
        }
    }

    /// The row `key` of `table` as stored, encrypted.
    #[cfg(test)]
    pub(crate) fn raw_row_for_tests(&self, table: &str, key: &[u8]) -> Option<Vec<u8>> {
        self.backend.as_ref()?.get(table, key).ok()?
    }

    /// Plant a rate-limit trip dated `timestamp`, as someone who can write
    /// the vault folder can.
    #[cfg(test)]
    pub(crate) fn forge_trip_for_tests(&self, timestamp: u64) {
        let hmac_key = crate::rate_limit::derive_hmac_key(&self.header.salt);
        crate::rate_limit::forge_trip_for_tests(&self.path, &hmac_key, timestamp);
    }

    /// Remove the config row `key`, as someone editing `keep.db` would.
    #[cfg(test)]
    pub(crate) fn remove_config_for_tests(&self, key: &[u8]) -> Result<bool> {
        self.backend
            .as_ref()
            .ok_or(KeepError::Locked)?
            .delete(CONFIG_TABLE, key)
    }

    /// Store `value` encrypted under the config `key`, with the key inside
    /// the encrypted value, so it cannot be moved under another key. The
    /// value is one opaque blob under the data key, which rotation carries
    /// as it carries every config row; only keys no older keep reads are
    /// stored this way.
    pub(crate) fn set_config_bound(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.set_config_bytes(key, &bound_value(key, value))
    }

    /// Get the kill switch state from the vault.
    pub fn get_kill_switch(&self) -> Result<bool> {
        self.get_config_flag(b"kill_switch")
    }

    /// Set the kill switch state in the vault.
    pub fn set_kill_switch(&self, active: bool) -> Result<()> {
        self.set_config_flag(b"kill_switch", active)
    }

    /// Whether every agent credential is frozen.
    pub fn get_agent_freeze(&self) -> Result<bool> {
        self.get_config_flag(AGENT_FREEZE)
    }

    /// Write raw bytes into a table, for tests that corrupt a stored value.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn put_raw(&self, table: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.backend
            .as_ref()
            .ok_or(KeepError::Locked)?
            .put(table, key, value)
    }

    /// Every raw row of a table, for tests that copy a stored value.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn list_raw(&self, table: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.backend.as_ref().ok_or(KeepError::Locked)?.list(table)
    }

    /// Freeze or unfreeze every agent credential, moving the freeze epoch.
    pub fn set_agent_freeze(&self, frozen: bool) -> Result<()> {
        self.set_agent_frozen(None, frozen, None, &[]).map(|_| ())
    }

    /// The agent freeze epoch: one more on every freeze and unfreeze, of one
    /// credential or of every agent, so an unfreeze signed for an earlier
    /// epoch can be told apart from one for the current state.
    pub fn get_agent_freeze_epoch(&self) -> Result<u64> {
        match self.get_config_bound(AGENT_FREEZE_EPOCH)? {
            // Written when the vault is created and at every unlock, so a
            // missing one was deleted: read as 0, an unfreeze held back from
            // when the epoch was 0 would match it again.
            None => Err(StorageError::corrupted("the agent freeze epoch is missing").into()),
            Some(bytes) => <[u8; 8]>::try_from(bytes.as_slice())
                .map(u64::from_le_bytes)
                .map_err(|_| {
                    StorageError::corrupted("the agent freeze epoch is not 8 bytes").into()
                }),
        }
    }

    /// Freeze or unfreeze (`frozen`) agent credential `credential`, or every
    /// agent when it is `None`, move the freeze epoch on by one, and store
    /// the agent ledgers `ledgers`, all in one durable write, so a freeze
    /// never applies at an epoch that failed to move. Refused, with nothing
    /// written, when `expect_epoch` is given and is not the current epoch.
    /// Returns the new epoch.
    pub(crate) fn set_agent_frozen(
        &self,
        credential: Option<&[u8; 16]>,
        frozen: bool,
        expect_epoch: Option<u64>,
        ledgers: &[(&[u8], &[u8])],
    ) -> Result<EpochMoved> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let moved = self.epoch_write(frozen, expect_epoch, ledgers)?;
        let flag = match credential {
            Some(id) => {
                let existing = self
                    .load_agent_credential(id)?
                    .ok_or_else(|| KeepError::NotFound(hex::encode(id)))?;
                let mut updated = existing.clone();
                updated.frozen = frozen;
                updated.check_replaces(&existing)?;
                let serialized = Zeroizing::new(bincode_options().serialize(&updated)?);
                (
                    AGENT_CREDENTIALS_TABLE,
                    id.to_vec(),
                    self.encrypt_value(&serialized)?,
                )
            }
            None => (
                CONFIG_TABLE,
                AGENT_FREEZE.to_vec(),
                self.encrypt_value(&[u8::from(frozen)])?,
            ),
        };
        let mut ops = vec![AtomicOp {
            table: flag.0,
            key: &flag.1,
            value: Some(&flag.2),
        }];
        ops.extend(moved.ops(ledgers));
        backend.write_atomic(&ops)?;
        Ok(moved.result())
    }

    /// The freeze epoch's next value and the agent ledgers `ledgers`,
    /// encrypted, for a write that freezes or clears a freeze, refused when
    /// `expect_epoch` is given and is not the current epoch, or when a
    /// ledger is named twice. When the epoch cannot be read, a write that
    /// may go ahead regardless (`may_seed`: a freeze, or deleting a frozen
    /// credential) gets a freshly seeded epoch, and any other is refused.
    fn epoch_write(
        &self,
        may_seed: bool,
        expect_epoch: Option<u64>,
        ledgers: &[(&[u8], &[u8])],
    ) -> Result<EpochWrite> {
        let distinct: std::collections::HashSet<&[u8]> = ledgers.iter().map(|(k, _)| *k).collect();
        if distinct.len() != ledgers.len() {
            return Err(KeepError::invalid_input(
                "an agent ledger update names each ledger once",
            ));
        }
        let (next, seeded) = match self.get_agent_freeze_epoch() {
            Ok(epoch) => {
                if expect_epoch.is_some_and(|expected| expected != epoch) {
                    return Err(KeepError::invalid_input(format!(
                        "the agent freeze epoch moved to {epoch}: something froze or unfroze since"
                    )));
                }
                match epoch.checked_add(1) {
                    Some(next) => (next, false),
                    // At the end no unfreeze can apply, since one would have
                    // to move the epoch on; a freeze still goes ahead and
                    // leaves it there, so a freeze never fails open.
                    None if may_seed => (epoch, false),
                    None => {
                        return Err(
                            StorageError::corrupted("the agent freeze epoch is at its end").into(),
                        )
                    }
                }
            }
            Err(e) if may_seed => {
                tracing::error!(error = %e, "the agent freeze epoch cannot be read; the freeze goes ahead with a new one");
                (
                    seeded_epoch(self.seed_floor.load(std::sync::atomic::Ordering::Relaxed))?,
                    true,
                )
            }
            Err(e) => return Err(e),
        };
        Ok(EpochWrite {
            next,
            seeded,
            value: self.encrypt_value(&bound_value(AGENT_FREEZE_EPOCH, &next.to_le_bytes()))?,
            ledgers: ledgers
                .iter()
                .map(|(_, ledger)| self.encrypt_value(ledger))
                .collect::<Result<Vec<_>>>()?,
        })
    }

    /// A seeded epoch to write when the epoch's row is missing at unlock:
    /// one that no unfreeze held back from before can match, whatever agent
    /// rows were there or were wiped. Only creating a vault starts at 0.
    pub(crate) fn missing_agent_freeze_epoch(&self) -> Result<Option<u64>> {
        if self.agent_freeze_epoch_row()? {
            return Ok(None);
        }
        seeded_epoch(self.seed_floor.load(std::sync::atomic::Ordering::Relaxed)).map(Some)
    }

    /// A seeded epoch as unlock would write one.
    #[cfg(test)]
    pub(crate) fn missing_or_seeded_for_tests(&self) -> u64 {
        seeded_epoch(self.seed_floor.load(std::sync::atomic::Ordering::Relaxed)).unwrap()
    }

    /// Note the latest time the audit log recorded, in Unix seconds.
    pub(crate) fn set_seed_floor(&self, secs: i64) {
        self.seed_floor
            .fetch_max(secs, std::sync::atomic::Ordering::Relaxed);
    }

    /// Store the audit record `record` (serialized), and the agent freeze
    /// epoch `epoch` when given, in one write.
    pub(crate) fn set_audit_record(&self, record: &[u8], epoch: Option<u64>) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let record =
            self.encrypt_value(&bound_value(crate::audit_record::AUDIT_RECORD_KEY, record))?;
        let epoch = epoch
            .map(|e| self.encrypt_value(&bound_value(AGENT_FREEZE_EPOCH, &e.to_le_bytes())))
            .transpose()?;
        let mut ops = vec![AtomicOp {
            table: CONFIG_TABLE,
            key: crate::audit_record::AUDIT_RECORD_KEY,
            value: Some(&record),
        }];
        if let Some(epoch) = &epoch {
            ops.push(AtomicOp {
                table: CONFIG_TABLE,
                key: AGENT_FREEZE_EPOCH,
                value: Some(epoch),
            });
        }
        backend.write_atomic(&ops)
    }

    /// Whether the agent freeze epoch's row is there at all, readable or not.
    pub(crate) fn agent_freeze_epoch_row(&self) -> Result<bool> {
        Ok(self.config_row(AGENT_FREEZE_EPOCH)?.is_some())
    }

    /// Whether the vault holds any key, share, secret, wallet descriptor,
    /// agent credential or ledger, or the global agent freeze, readable or
    /// not: something whose making the audit log would have recorded.
    pub(crate) fn holds_logged_rows(&self) -> Result<bool> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        for table in [
            KEYS_TABLE,
            SHARES_TABLE,
            SECRETS_TABLE,
            DESCRIPTORS_TABLE,
            AGENT_CREDENTIALS_TABLE,
            AGENT_LEDGERS_TABLE,
        ] {
            if !backend.list(table)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(self.config_row(AGENT_FREEZE)?.is_some())
    }

    /// The latest `created_at` of any key, share, secret, wallet descriptor
    /// or agent credential that can be read, or a secret's `updated_at`, in
    /// Unix seconds; a row
    /// that cannot be decrypted or decoded is passed over. Only a failure to read the database is an
    /// error.
    pub(crate) fn latest_created_at(&self) -> Result<i64> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let open =
            |stored: &[u8]| -> Option<Zeroizing<Vec<u8>>> { self.decrypt_value(stored).ok() };
        let mut latest = i64::MIN;
        for (_, stored) in backend.list(KEYS_TABLE)? {
            if let Some(record) =
                open(&stored).and_then(|b| bincode_options().deserialize::<KeyRecord>(&b).ok())
            {
                latest = latest.max(record.created_at);
            }
        }
        for (_, stored) in backend.list(SHARES_TABLE)? {
            if let Some(share) = open(&stored).and_then(|b| deserialize_stored_share(&b).ok()) {
                latest = latest.max(share.metadata.created_at);
            }
        }
        for (_, stored) in backend.list(SECRETS_TABLE)? {
            if let Some(secret) =
                open(&stored).and_then(|b| bincode_options().deserialize::<SecretRecord>(&b).ok())
            {
                latest = latest.max(secret.created_at.max(secret.updated_at));
            }
        }
        for (_, stored) in backend.list(DESCRIPTORS_TABLE)? {
            if let Some(descriptor) =
                open(&stored).and_then(|b| serde_json::from_slice::<WalletDescriptor>(&b).ok())
            {
                latest = latest.max(i64::try_from(descriptor.created_at).unwrap_or(i64::MAX));
            }
        }
        for (key, stored) in backend.list(AGENT_CREDENTIALS_TABLE)? {
            if let Ok(credential) = self.decode_agent_credential(&key, &stored) {
                latest = latest.max(i64::try_from(credential.created_at).unwrap_or(i64::MAX));
            }
        }
        Ok(latest)
    }

    /// Note that a data key rotation is under way (`true`), in a row the
    /// rotation itself carries to the new key, or that it finished (`false`).
    /// A log found under a key the vault no longer has is put down to an
    /// interrupted rotation only while the note is there.
    pub(crate) fn set_rotation_in_progress(&self, in_progress: bool) -> Result<()> {
        if in_progress {
            return self.set_config_bound(ROTATION_IN_PROGRESS, &[1]);
        }
        self.backend
            .as_ref()
            .ok_or(KeepError::Locked)?
            .delete(CONFIG_TABLE, ROTATION_IN_PROGRESS)
            .map(|_| ())
    }

    /// Whether a data key rotation was noted under way and not finished. A
    /// note that cannot be read counts as none.
    pub(crate) fn rotation_in_progress(&self) -> bool {
        matches!(self.get_config_bound(ROTATION_IN_PROGRESS), Ok(Some(_)))
    }

    /// Get the proxy configuration from the vault.
    pub fn get_proxy_config(&self) -> Result<ProxyConfig> {
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let Some(encrypted_bytes) = backend.get(CONFIG_TABLE, b"proxy_config")? else {
            return Ok(ProxyConfig::default());
        };

        let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
        let decrypted = crypto::decrypt(&encrypted, data_key)?;
        let decrypted_bytes = decrypted.as_slice()?;
        serde_json::from_slice(&decrypted_bytes)
            .map_err(|e| KeepError::Other(format!("json deserialization failed: {e}")))
    }

    /// Set the proxy configuration in the vault.
    pub fn set_proxy_config(&self, config: &ProxyConfig) -> Result<()> {
        if config.port == 0 {
            return Err(KeepError::InvalidInput(
                "proxy port must be non-zero".into(),
            ));
        }
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let serialized = serde_json::to_vec(config)
            .map_err(|e| KeepError::Other(format!("json serialization failed: {e}")))?;
        let encrypted = crypto::encrypt(&serialized, data_key)?;
        let encrypted_bytes = encrypted.to_bytes();

        backend.put(CONFIG_TABLE, b"proxy_config", &encrypted_bytes)?;
        Ok(())
    }

    /// Store a key health status record.
    pub fn store_health_status(&self, status: &KeyHealthStatus) -> Result<()> {
        debug!(
            group = %hex::encode(status.group_pubkey),
            share = status.share_index,
            responsive = status.responsive,
            "storing health status"
        );
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let key = health_status_key(&status.group_pubkey, status.share_index);
        let serialized = serde_json::to_vec(status)
            .map_err(|e| KeepError::Other(format!("json serialization failed: {e}")))?;
        let encrypted = crypto::encrypt(&serialized, data_key)?;
        backend.put(HEALTH_STATUS_TABLE, key.as_bytes(), &encrypted.to_bytes())?;
        Ok(())
    }

    /// Get a key health status record.
    pub fn get_health_status(
        &self,
        group_pubkey: &[u8; 32],
        share_index: u16,
    ) -> Result<Option<KeyHealthStatus>> {
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let key = health_status_key(group_pubkey, share_index);
        let Some(encrypted_bytes) = backend.get(HEALTH_STATUS_TABLE, key.as_bytes())? else {
            return Ok(None);
        };

        let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
        let decrypted = crypto::decrypt(&encrypted, data_key)?;
        let decrypted_bytes = decrypted.as_slice()?;
        let status: KeyHealthStatus = serde_json::from_slice(&decrypted_bytes)
            .map_err(|e| KeepError::Other(format!("json deserialization failed: {e}")))?;
        Ok(Some(status))
    }

    /// List all key health status records.
    pub fn list_health_statuses(&self) -> Result<Vec<KeyHealthStatus>> {
        let data_key = self.data_key.as_ref().ok_or(KeepError::Locked)?;
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;

        let entries = backend.list(HEALTH_STATUS_TABLE)?;
        let mut statuses = Vec::new();

        for (_, encrypted_bytes) in entries {
            let encrypted = EncryptedData::from_bytes(&encrypted_bytes)?;
            let decrypted = crypto::decrypt(&encrypted, data_key)?;
            let decrypted_bytes = decrypted.as_slice()?;
            let status: KeyHealthStatus = serde_json::from_slice(&decrypted_bytes)
                .map_err(|e| KeepError::Other(format!("json deserialization failed: {e}")))?;
            statuses.push(status);
        }

        Ok(statuses)
    }

    /// Delete a key health status record.
    pub fn delete_health_status(&self, group_pubkey: &[u8; 32], share_index: u16) -> Result<()> {
        let backend = self.backend.as_ref().ok_or(KeepError::Locked)?;
        let key = health_status_key(group_pubkey, share_index);
        if backend.delete(HEALTH_STATUS_TABLE, key.as_bytes())? {
            Ok(())
        } else {
            Err(KeepError::KeyNotFound(format!(
                "health status for share {share_index} not found"
            )))
        }
    }
}

fn health_status_key(group_pubkey: &[u8; 32], share_index: u16) -> String {
    format!("{}:{}", hex::encode(group_pubkey), share_index)
}

/// Compose the storage key for a wallet descriptor row:
/// `group_pubkey (32) || version_be (4)`.
pub(crate) fn descriptor_storage_key(group_pubkey: &[u8; 32], version: u32) -> [u8; 36] {
    let mut key = [0u8; 36];
    key[..32].copy_from_slice(group_pubkey);
    key[32..36].copy_from_slice(&version.to_be_bytes());
    key
}

/// Extract the version from the trailing 4 big-endian bytes of a descriptor
/// row key. Caller must have verified `key.len() == 36`.
fn descriptor_key_version(key: &[u8]) -> u32 {
    let mut v_bytes = [0u8; 4];
    v_bytes.copy_from_slice(&key[32..36]);
    u32::from_be_bytes(v_bytes)
}

/// Strictly parse a descriptor row key, returning its version. Fails closed on
/// any non-36-byte key: post-migration every row is `group||version_be`, so an
/// unexpected length means the v4->v5 migration did not complete and the caller
/// must not silently miss data.
fn require_versioned_descriptor_key(key: &[u8]) -> Result<u32> {
    if key.len() != 36 {
        return Err(KeepError::Other(format!(
            "wallet_descriptors row has unexpected key length {} (expected 36); migration to v5 incomplete",
            key.len()
        )));
    }
    Ok(descriptor_key_version(key))
}

/// Parse a descriptor row key produced by [`descriptor_storage_key`] and
/// return its version. Returns `None` for any legacy 32-byte row that
/// matches the group prefix; the v4->v5 migration was expected to rewrite
/// those, so a remaining row is logged as a warning rather than silently
/// dropped. `op` tags the call site (e.g. `"lookup"`, `"delete"`) so log
/// readers can tell which scan surfaced the leftover.
fn parse_versioned_descriptor_key(
    key: &[u8],
    group_pubkey: &[u8; 32],
    op: &'static str,
) -> Option<u32> {
    if key.len() != 36 {
        warn!(
            group = %hex::encode(group_pubkey),
            key_len = key.len(),
            op,
            "skipping non-versioned descriptor row under group prefix (expected migration to v5)"
        );
        return None;
    }
    Some(descriptor_key_version(key))
}

/// Self-describing version prefix on the persisted `StoredShare` blob.
///
/// bincode is not self-describing, so a `#[serde(default)]` field appended to
/// `StoredShare` cannot be filled in from an older blob that lacks it. Rather
/// than guess the layout by trying multiple deserializations, new writes carry
/// an explicit `magic || version` prefix that unambiguously identifies the
/// layout. Blobs without the prefix are pre-versioning data (v0), which is
/// always secp256k1.
const SHARE_FORMAT_MAGIC: &[u8; 4] = b"KSH1";
const SHARE_FORMAT_V1: u8 = 1;
/// Adds `ShareMetadata::group_subkey_secret`.
const SHARE_FORMAT_V2: u8 = 2;
/// Adds `ShareMetadata::wallet_chaincode`.
const SHARE_FORMAT_V3: u8 = 3;

/// `ShareMetadata` as stored in unprefixed and v1 blobs, before
/// `group_subkey_secret` existed. bincode is positional, so those blobs are read
/// through this frozen copy, never through the current struct.
#[derive(serde::Serialize, serde::Deserialize)]
struct ShareMetadataV1 {
    identifier: u16,
    threshold: u16,
    total_shares: u16,
    group_pubkey: [u8; 32],
    name: String,
    created_at: i64,
    last_used: Option<i64>,
    sign_count: u64,
    did_backup: bool,
}

impl From<ShareMetadataV1> for crate::frost::ShareMetadata {
    fn from(v1: ShareMetadataV1) -> Self {
        Self {
            identifier: v1.identifier,
            threshold: v1.threshold,
            total_shares: v1.total_shares,
            group_pubkey: v1.group_pubkey,
            name: v1.name,
            created_at: v1.created_at,
            last_used: v1.last_used,
            sign_count: v1.sign_count,
            did_backup: v1.did_backup,
            group_subkey_secret: None,
            wallet_chaincode: None,
        }
    }
}

/// `ShareMetadata` as stored in v2 blobs, before `wallet_chaincode` existed.
#[derive(serde::Serialize, serde::Deserialize)]
struct ShareMetadataV2 {
    identifier: u16,
    threshold: u16,
    total_shares: u16,
    group_pubkey: [u8; 32],
    name: String,
    created_at: i64,
    last_used: Option<i64>,
    sign_count: u64,
    did_backup: bool,
    group_subkey_secret: Option<[u8; 32]>,
}

impl Drop for ShareMetadataV2 {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.group_subkey_secret);
    }
}

impl From<ShareMetadataV2> for crate::frost::ShareMetadata {
    fn from(mut v2: ShareMetadataV2) -> Self {
        Self {
            identifier: v2.identifier,
            threshold: v2.threshold,
            total_shares: v2.total_shares,
            group_pubkey: v2.group_pubkey,
            name: std::mem::take(&mut v2.name),
            created_at: v2.created_at,
            last_used: v2.last_used,
            sign_count: v2.sign_count,
            did_backup: v2.did_backup,
            group_subkey_secret: v2.group_subkey_secret.take(),
            wallet_chaincode: None,
        }
    }
}

/// Serialize a `StoredShare` with the explicit version prefix.
///
/// A share without a wallet chaincode is written in the v2 layout, so the
/// previous release can still read it. Only a chaincode needs v3.
pub(crate) fn serialize_stored_share(share: &StoredShare) -> Result<Vec<u8>> {
    let (version, body) = if share.metadata.wallet_chaincode.is_some() {
        (SHARE_FORMAT_V3, bincode_options().serialize(share)?)
    } else {
        (
            SHARE_FORMAT_V2,
            bincode_options().serialize(&StoredShareV2Ref::from(share))?,
        )
    };
    let mut out = Vec::with_capacity(SHARE_FORMAT_MAGIC.len() + 1 + body.len());
    out.extend_from_slice(SHARE_FORMAT_MAGIC);
    out.push(version);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Borrowed v2 layout of a `StoredShare`, field for field the same as
/// [`ShareMetadataV2`] in a v2 `StoredShare`.
#[derive(serde::Serialize)]
struct StoredShareV2Ref<'a> {
    identifier: u16,
    threshold: u16,
    total_shares: u16,
    group_pubkey: &'a [u8; 32],
    name: &'a str,
    created_at: i64,
    last_used: Option<i64>,
    sign_count: u64,
    did_backup: bool,
    group_subkey_secret: &'a Option<[u8; 32]>,
    encrypted_key_package: &'a [u8],
    pubkey_package: &'a [u8],
    ciphersuite: crate::frost::Ciphersuite,
}

impl<'a> From<&'a StoredShare> for StoredShareV2Ref<'a> {
    fn from(share: &'a StoredShare) -> Self {
        let StoredShare {
            metadata,
            encrypted_key_package,
            pubkey_package,
            ciphersuite,
        } = share;
        let crate::frost::ShareMetadata {
            identifier,
            threshold,
            total_shares,
            group_pubkey,
            name,
            created_at,
            last_used,
            sign_count,
            did_backup,
            group_subkey_secret,
            wallet_chaincode: _,
        } = metadata;
        Self {
            identifier: *identifier,
            threshold: *threshold,
            total_shares: *total_shares,
            group_pubkey,
            name,
            created_at: *created_at,
            last_used: *last_used,
            sign_count: *sign_count,
            did_backup: *did_backup,
            group_subkey_secret,
            encrypted_key_package,
            pubkey_package,
            ciphersuite: *ciphersuite,
        }
    }
}

/// Deserialize a `StoredShare`, dispatching on the explicit version prefix.
///
/// A blob carrying the `KSH1` magic is parsed strictly as the layout its
/// version byte names: v1 is the layout before `group_subkey_secret`, v2 the
/// layout before `wallet_chaincode`, v3 the current one. A blob without the magic is pre-versioning data: it is parsed as
/// the legacy three-field layout and the tag defaults to `Secp256k1Tr`. This is parse-don't-guess: the prefix names
/// the layout instead of inferring it from a failed deserialization. The
/// ciphersuite tag stays bound in the AEAD AAD, so a misclassification (e.g. an
/// adversarially prefixed legacy blob) still fails closed at the MAC rather
/// than yielding a wrong key.
pub(crate) fn deserialize_stored_share(bytes: &[u8]) -> Result<StoredShare> {
    match bytes.strip_prefix(SHARE_FORMAT_MAGIC.as_slice()) {
        Some([SHARE_FORMAT_V3, body @ ..]) => {
            Ok(bincode_options().deserialize::<StoredShare>(body)?)
        }
        Some([SHARE_FORMAT_V2, body @ ..]) => {
            #[derive(serde::Deserialize)]
            struct StoredShareV2 {
                metadata: ShareMetadataV2,
                encrypted_key_package: Vec<u8>,
                pubkey_package: Vec<u8>,
                ciphersuite: crate::frost::Ciphersuite,
            }
            let v2: StoredShareV2 = bincode_options().deserialize(body)?;
            Ok(StoredShare {
                metadata: v2.metadata.into(),
                encrypted_key_package: v2.encrypted_key_package,
                pubkey_package: v2.pubkey_package,
                ciphersuite: v2.ciphersuite,
            })
        }
        Some([SHARE_FORMAT_V1, body @ ..]) => {
            #[derive(serde::Deserialize)]
            struct StoredShareV1 {
                metadata: ShareMetadataV1,
                encrypted_key_package: Vec<u8>,
                pubkey_package: Vec<u8>,
                ciphersuite: crate::frost::Ciphersuite,
            }
            let v1: StoredShareV1 = bincode_options().deserialize(body)?;
            Ok(StoredShare {
                metadata: v1.metadata.into(),
                encrypted_key_package: v1.encrypted_key_package,
                pubkey_package: v1.pubkey_package,
                ciphersuite: v1.ciphersuite,
            })
        }
        _ => {
            #[derive(serde::Deserialize)]
            struct LegacyStoredShare {
                metadata: ShareMetadataV1,
                encrypted_key_package: Vec<u8>,
                pubkey_package: Vec<u8>,
            }
            let legacy: LegacyStoredShare = bincode_options().deserialize(bytes)?;
            Ok(StoredShare {
                metadata: legacy.metadata.into(),
                encrypted_key_package: legacy.encrypted_key_package,
                pubkey_package: legacy.pubkey_package,
                ciphersuite: crate::frost::Ciphersuite::Secp256k1Tr,
            })
        }
    }
}

pub(crate) fn share_id(group_pubkey: &[u8; 32], identifier: u16) -> [u8; 32] {
    let mut data = [0u8; 34];
    data[..32].copy_from_slice(group_pubkey);
    data[32..34].copy_from_slice(&identifier.to_le_bytes());
    crypto::blake2b_256(&data)
}

impl Drop for Storage {
    fn drop(&mut self) {
        self.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn metadata_v1(identifier: u16, name: &str) -> ShareMetadataV1 {
        ShareMetadataV1 {
            identifier,
            threshold: 2,
            total_shares: 3,
            group_pubkey: [3u8; 32],
            name: name.into(),
            created_at: 1_700_000_000,
            last_used: Some(1_700_000_100),
            sign_count: 4,
            did_backup: true,
        }
    }

    #[test]
    fn test_v1_stored_share_blob_loads_without_a_subkey() {
        #[derive(serde::Serialize)]
        struct StoredShareV1 {
            metadata: ShareMetadataV1,
            encrypted_key_package: Vec<u8>,
            pubkey_package: Vec<u8>,
            ciphersuite: crate::frost::Ciphersuite,
        }

        let v1 = StoredShareV1 {
            metadata: metadata_v1(2, "v1"),
            encrypted_key_package: vec![5u8; 60],
            pubkey_package: vec![6u8; 33],
            ciphersuite: crate::frost::Ciphersuite::Ed25519,
        };
        let mut blob = SHARE_FORMAT_MAGIC.to_vec();
        blob.push(SHARE_FORMAT_V1);
        blob.extend(bincode_options().serialize(&v1).unwrap());

        let loaded = deserialize_stored_share(&blob).unwrap();
        assert_eq!(loaded.metadata.identifier, 2);
        assert_eq!(loaded.metadata.name, "v1");
        assert_eq!(loaded.metadata.last_used, Some(1_700_000_100));
        assert_eq!(loaded.metadata.sign_count, 4);
        assert!(loaded.metadata.did_backup);
        assert_eq!(loaded.metadata.group_subkey_secret, None);
        assert_eq!(loaded.metadata.wallet_chaincode, None);
        assert_eq!(loaded.encrypted_key_package, vec![5u8; 60]);
        assert_eq!(loaded.pubkey_package, vec![6u8; 33]);
        assert_eq!(loaded.ciphersuite, crate::frost::Ciphersuite::Ed25519);
    }

    #[test]
    fn test_v2_stored_share_blob_loads_without_a_wallet_chaincode() {
        #[derive(serde::Serialize)]
        struct StoredShareV2 {
            metadata: ShareMetadataV2,
            encrypted_key_package: Vec<u8>,
            pubkey_package: Vec<u8>,
            ciphersuite: crate::frost::Ciphersuite,
        }

        let v1 = metadata_v1(3, "v2");
        let v2 = StoredShareV2 {
            metadata: ShareMetadataV2 {
                identifier: v1.identifier,
                threshold: v1.threshold,
                total_shares: v1.total_shares,
                group_pubkey: v1.group_pubkey,
                name: v1.name.clone(),
                created_at: v1.created_at,
                last_used: v1.last_used,
                sign_count: v1.sign_count,
                did_backup: v1.did_backup,
                group_subkey_secret: Some([9u8; 32]),
            },
            encrypted_key_package: vec![5u8; 60],
            pubkey_package: vec![6u8; 33],
            ciphersuite: crate::frost::Ciphersuite::Secp256k1Tr,
        };
        let mut blob = SHARE_FORMAT_MAGIC.to_vec();
        blob.push(SHARE_FORMAT_V2);
        blob.extend(bincode_options().serialize(&v2).unwrap());

        let loaded = deserialize_stored_share(&blob).unwrap();
        assert_eq!(
            serialize_stored_share(&loaded).unwrap(),
            blob,
            "a share without a chaincode is written in exactly the v2 layout"
        );
        assert_eq!(loaded.metadata.identifier, 3);
        assert_eq!(loaded.metadata.name, "v2");
        assert_eq!(loaded.metadata.last_used, Some(1_700_000_100));
        assert_eq!(loaded.metadata.sign_count, 4);
        assert!(loaded.metadata.did_backup);
        assert_eq!(loaded.metadata.group_subkey_secret, Some([9u8; 32]));
        assert_eq!(loaded.metadata.wallet_chaincode, None);
        assert_eq!(loaded.encrypted_key_package, vec![5u8; 60]);
        assert_eq!(loaded.pubkey_package, vec![6u8; 33]);
    }

    #[test]
    fn test_stored_share_uses_v3_only_with_a_wallet_chaincode() {
        for (chaincode, version) in [
            (None, SHARE_FORMAT_V2),
            (Some([0x42u8; 32]), SHARE_FORMAT_V3),
        ] {
            let mut metadata = crate::frost::ShareMetadata::new(4, 2, 3, [4u8; 32], "v3".into())
                .with_group_subkey_secret([9u8; 32]);
            metadata.wallet_chaincode = chaincode;
            let share = StoredShare {
                metadata,
                encrypted_key_package: vec![7u8; 50],
                pubkey_package: vec![8u8; 33],
                ciphersuite: crate::frost::Ciphersuite::Secp256k1Tr,
            };
            let blob = serialize_stored_share(&share).unwrap();
            assert_eq!(blob[SHARE_FORMAT_MAGIC.len()], version);
            let loaded = deserialize_stored_share(&blob).unwrap();
            assert_eq!(loaded.metadata.wallet_chaincode, chaincode);
            assert_eq!(loaded.metadata.group_subkey_secret, Some([9u8; 32]));
            assert_eq!(loaded.metadata.identifier, 4);
            assert_eq!(loaded.encrypted_key_package, vec![7u8; 50]);
        }
    }

    #[test]
    fn test_subkey_secret_roundtrips_in_the_current_layout() {
        let share = StoredShare {
            metadata: crate::frost::ShareMetadata::new(3, 2, 3, [4u8; 32], "dkg".into())
                .with_group_subkey_secret([9u8; 32]),
            encrypted_key_package: vec![7u8; 50],
            pubkey_package: vec![8u8; 33],
            ciphersuite: crate::frost::Ciphersuite::Secp256k1Tr,
        };
        let loaded = deserialize_stored_share(&serialize_stored_share(&share).unwrap()).unwrap();
        assert_eq!(loaded.metadata.group_subkey_secret, Some([9u8; 32]));
        assert_eq!(loaded.encrypted_key_package, vec![7u8; 50]);
    }

    #[test]
    fn test_legacy_stored_share_blob_loads_as_secp256k1() {
        use bincode::Options;

        #[derive(serde::Serialize)]
        struct LegacyStoredShare {
            metadata: ShareMetadataV1,
            encrypted_key_package: Vec<u8>,
            pubkey_package: Vec<u8>,
        }

        let legacy = LegacyStoredShare {
            metadata: metadata_v1(1, "old"),
            encrypted_key_package: vec![1u8; 64],
            pubkey_package: vec![2u8; 33],
        };

        let opts = || {
            bincode::options()
                .with_fixint_encoding()
                .allow_trailing_bytes()
        };

        // A blob written by the old default-options path and the configured path.
        for blob in [
            bincode::serialize(&legacy).unwrap(),
            opts().serialize(&legacy).unwrap(),
        ] {
            let loaded = deserialize_stored_share(&blob).unwrap();
            assert_eq!(loaded.ciphersuite, crate::frost::Ciphersuite::Secp256k1Tr);
            assert_eq!(loaded.metadata.identifier, 1);
            assert_eq!(loaded.metadata.wallet_chaincode, None);
            assert_eq!(loaded.encrypted_key_package, vec![1u8; 64]);
            assert_eq!(loaded.pubkey_package, vec![2u8; 33]);
        }
    }

    #[test]
    fn test_new_stored_share_blob_roundtrips() {
        let share = StoredShare {
            metadata: crate::frost::ShareMetadata::new(2, 2, 3, [4u8; 32], "new".into()),
            encrypted_key_package: vec![7u8; 50],
            pubkey_package: vec![8u8; 33],
            ciphersuite: crate::frost::Ciphersuite::Ed25519,
        };

        let blob = serialize_stored_share(&share).unwrap();
        assert!(blob.starts_with(SHARE_FORMAT_MAGIC));
        assert_eq!(blob[SHARE_FORMAT_MAGIC.len()], SHARE_FORMAT_V2);

        let loaded = deserialize_stored_share(&blob).unwrap();
        assert_eq!(loaded.ciphersuite, crate::frost::Ciphersuite::Ed25519);
        assert_eq!(loaded.metadata.identifier, 2);
        assert_eq!(loaded.encrypted_key_package, vec![7u8; 50]);
    }

    #[test]
    fn test_versioned_blob_does_not_parse_as_legacy() {
        // A v1-prefixed Ed25519 blob must never be silently read through the
        // legacy (always-secp256k1) path. The magic dispatches it strictly to
        // the current layout, preserving its real ciphersuite tag.
        let share = StoredShare {
            metadata: crate::frost::ShareMetadata::new(5, 2, 3, [6u8; 32], "v1".into()),
            encrypted_key_package: vec![1u8; 40],
            pubkey_package: vec![2u8; 32],
            ciphersuite: crate::frost::Ciphersuite::Ed25519,
        };
        let blob = serialize_stored_share(&share).unwrap();
        let loaded = deserialize_stored_share(&blob).unwrap();
        assert_eq!(loaded.ciphersuite, crate::frost::Ciphersuite::Ed25519);
    }

    #[test]
    fn test_legacy_blob_cannot_be_misread_as_ed25519() {
        // A legacy (unprefixed) blob is always loaded as secp256k1; there is no
        // input shape that makes the legacy path yield a different ciphersuite.
        use bincode::Options;

        #[derive(serde::Serialize)]
        struct LegacyStoredShare {
            metadata: ShareMetadataV1,
            encrypted_key_package: Vec<u8>,
            pubkey_package: Vec<u8>,
        }

        let legacy = LegacyStoredShare {
            metadata: metadata_v1(9, "legacy"),
            encrypted_key_package: vec![3u8; 48],
            pubkey_package: vec![4u8; 33],
        };
        let blob = bincode::options()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .serialize(&legacy)
            .unwrap();

        let loaded = deserialize_stored_share(&blob).unwrap();
        assert_eq!(loaded.ciphersuite, crate::frost::Ciphersuite::Secp256k1Tr);
    }

    #[test]
    fn test_stored_share_envelope_byte_identity_preserved() {
        // The version prefix lives on the plaintext StoredShare serialization,
        // independent of the AEAD envelope. A secp256k1 share's encrypted_key_package
        // (empty AAD) is byte-identical to what plain crypto::encrypt produces.
        let key = crypto::SecretKey::generate().unwrap();
        let pkg = crate::frost::SharePackage::from_bytes(
            crate::frost::ShareMetadata::new(1, 2, 3, [7u8; 32], "x".into()),
            vec![1, 2, 3, 4],
            vec![9, 9, 9],
        );
        let stored = StoredShare::encrypt(&pkg, &key).unwrap();
        let restored = stored.decrypt(&key).unwrap();
        assert_eq!(restored.key_package_bytes(), pkg.key_package_bytes());
        assert_eq!(stored.ciphersuite, crate::frost::Ciphersuite::Secp256k1Tr);
    }

    #[test]
    fn test_storage_create_and_unlock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-keep");

        {
            let storage = Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
            assert!(storage.is_unlocked());
        }

        {
            let mut storage = Storage::open(&path).unwrap();
            assert!(!storage.is_unlocked());

            storage.unlock("password").unwrap();
            assert!(storage.is_unlocked());
        }
    }

    // A backend that fails to open after a correct password leaves the vault
    // locked, so the next unlock opens it rather than reporting success.
    #[test]
    fn a_failed_backend_open_leaves_the_vault_locked() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-keep");
        Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
        let db = path.join("keep.db");
        let aside = dir.path().join("keep.db.aside");
        std::fs::rename(&db, &aside).unwrap();
        std::fs::create_dir(&db).unwrap();

        let mut storage = Storage::open(&path).unwrap();
        assert!(storage.unlock("password").is_err());
        assert!(!storage.is_unlocked());

        std::fs::remove_dir(&db).unwrap();
        std::fs::rename(&aside, &db).unwrap();
        storage.unlock("password").unwrap();
        assert!(storage.is_unlocked());
        assert!(storage.backend.is_some());

        storage.backend = None;
        storage.unlock("password").unwrap();
        assert!(storage.backend.is_some());
    }

    #[test]
    fn open_missing_directory_reports_not_found() {
        let dir = tempdir().unwrap();
        match Storage::open(&dir.path().join("absent")) {
            Err(KeepError::NotFound(_)) => {}
            Err(e) => panic!("expected NotFound for a missing directory, got {e:?}"),
            Ok(_) => panic!("expected NotFound for a missing directory, but open succeeded"),
        }
    }

    #[test]
    fn open_vault_missing_header_is_not_reported_as_not_found() {
        // A vault whose header was deleted must never be mistaken for an empty
        // path: a caller provisioning on NotFound would create a fresh vault over
        // the existing keep.db, unrecoverably losing the shares it holds.
        let dir = tempdir().unwrap();
        let path = dir.path().join("v");
        Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
        std::fs::remove_file(path.join("keep.hdr")).unwrap();
        assert!(path.join("keep.db").exists(), "vault data still present");
        match Storage::open(&path) {
            // The distinct corrupt-format error is the contract: pin it so a
            // future fall-through to fs::read's Io(NotFound) is caught here.
            Err(KeepError::StorageErr(StorageError::InvalidFormat { .. })) => {}
            Err(KeepError::NotFound(_)) => {
                panic!("must NOT report NotFound while vault data is present")
            }
            Err(e) => panic!("expected InvalidFormat, got {e:?}"),
            Ok(_) => panic!("must not open a vault with no header"),
        }
    }

    #[test]
    fn open_hidden_volume_dir_without_header_is_not_reported_as_not_found() {
        // keep.vault (+ keep.db) with no keep.hdr is a hidden-volume layout;
        // reporting it as NotFound would let a caller provision a plain vault over
        // it, landing a keep.hdr next to keep.vault and breaking deniability.
        let dir = tempdir().unwrap();
        let path = dir.path().join("hv");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("keep.vault"), b"ciphertext").unwrap();
        std::fs::write(path.join("keep.db"), b"db").unwrap();
        match Storage::open(&path) {
            Err(KeepError::StorageErr(StorageError::InvalidFormat { .. })) => {}
            Err(KeepError::NotFound(_)) => {
                panic!("must NOT report NotFound for a hidden-volume directory")
            }
            Err(e) => panic!("expected InvalidFormat, got {e:?}"),
            Ok(_) => panic!("must not open a headerless hidden-volume directory"),
        }
    }

    #[test]
    fn open_succeeds_with_valid_header_and_stale_rotation_backups() {
        // The guard runs after recover_rotation_artifacts and must be a no-op when
        // the header is present, even with stale rotation backups beside it: a
        // valid vault must still open.
        let dir = tempdir().unwrap();
        let path = dir.path().join("v");
        Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
        // A backup that differs from the live header is treated as stale (the
        // rewrite completed), so recovery deletes it without touching keep.db.
        std::fs::write(path.join("keep.hdr.backup"), b"stale-different-header").unwrap();
        std::fs::write(path.join("keep.db.backup"), b"stale-db").unwrap();

        let mut storage =
            Storage::open(&path).expect("valid vault must open despite stale backups");
        storage.unlock("password").expect("unlock after open");
        assert!(storage.is_unlocked());
    }

    #[test]
    fn open_existing_empty_directory_reports_not_found() {
        // A pre-created empty volume must read as NotFound (not an IO error) so a
        // provisioning caller treats it as a fresh install. Pairs with create
        // accepting an existing empty directory.
        let dir = tempdir().unwrap();
        let path = dir.path().join("empty");
        std::fs::create_dir_all(&path).unwrap();
        match Storage::open(&path) {
            Err(KeepError::NotFound(_)) => {}
            Err(e) => panic!("expected NotFound for an existing empty dir, got {e:?}"),
            Ok(_) => panic!("must not open an empty directory as a vault"),
        }
    }

    #[test]
    fn create_into_existing_empty_directory_succeeds() {
        // First-run into a pre-created empty volume (Docker named volume,
        // Kubernetes emptyDir) must work rather than fail with AlreadyExists.
        let dir = tempdir().unwrap();
        let path = dir.path().join("pre-made");
        std::fs::create_dir_all(&path).unwrap();
        {
            let storage = Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
            assert!(storage.is_unlocked());
        }
        // Round-trips: the freshly created vault reopens and unlocks.
        let mut reopened = Storage::open(&path).unwrap();
        reopened.unlock("password").unwrap();
        assert!(reopened.is_unlocked());
    }

    #[test]
    fn create_refuses_existing_directory_holding_a_vault() {
        // Re-creating over an existing vault must never clobber it.
        let dir = tempdir().unwrap();
        let path = dir.path().join("v");
        Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
        match Storage::create(&path, "password", Argon2Params::TESTING) {
            Err(KeepError::AlreadyExists(_)) => {}
            Err(e) => panic!("expected AlreadyExists over an existing vault, got {e:?}"),
            Ok(_) => panic!("must not create over an existing vault"),
        }
    }

    #[test]
    fn create_refuses_dir_holding_any_single_vault_artifact() {
        // Each artifact alone (including a lone rotation backup, which open()'s
        // recovery would delete as stale) must block provisioning, covering the
        // standard, hidden-volume, and partially-corrupted layouts.
        for artifact in [
            "keep.hdr",
            "keep.db",
            "keep.vault",
            "keep.hdr.backup",
            "keep.db.backup",
        ] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("v");
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join(artifact), b"x").unwrap();
            match Storage::create(&path, "password", Argon2Params::TESTING) {
                Err(KeepError::AlreadyExists(_)) => {}
                Err(e) => panic!("expected AlreadyExists for a dir holding {artifact}, got {e:?}"),
                Ok(_) => panic!("must not provision into a dir holding {artifact}"),
            }
        }
    }

    #[test]
    fn test_storage_wrong_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-keep");

        Storage::create(&path, "correctpass", Argon2Params::TESTING).unwrap();

        let mut storage = Storage::open(&path).unwrap();
        let result = storage.unlock("wrongpass");
        assert!(result.is_err());
    }

    #[test]
    fn secret_store_load_list_delete_round_trips() {
        use crate::secret::{SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();

        let rec = SecretRecord::new(
            "GitHub login".into(),
            SecretKind::Password,
            b"hunter2".to_vec(),
        )
        .unwrap();
        let id = rec.id;
        storage.store_secret(&rec).unwrap();

        let loaded = storage.load_secret(&id).unwrap();
        assert_eq!(loaded.id, id);
        assert_eq!(loaded.name, "GitHub login");
        assert_eq!(loaded.kind, SecretKind::Password);
        assert_eq!(loaded.value, b"hunter2");

        assert_eq!(storage.list_secrets().unwrap().len(), 1);

        storage.delete_secret(&id).unwrap();
        assert!(storage.load_secret(&id).is_err());
        assert!(storage.list_secrets().unwrap().is_empty());
        // Deleting a missing secret errors rather than silently succeeding.
        assert!(storage.delete_secret(&id).is_err());
    }

    #[test]
    fn sealed_secret_store_load_seal_and_delete_removes_both() {
        use crate::secret::{seal_value, unseal_value, SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();
        let oprf_key = crypto::SecretKey::generate().unwrap();

        let mut rec = SecretRecord::new("api".into(), SecretKind::ApiToken, Vec::new()).unwrap();
        let id = rec.id;
        let (value_ct, seal) = seal_value(b"tok", &oprf_key, hex::encode(id), 2).unwrap();
        rec.value = value_ct;
        storage.store_sealed_secret(&rec, &seal).unwrap();

        // A normal load returns the DEK-ciphertext (still gated); the seal loads
        // and the value unseals under the OPRF key.
        let loaded = storage.load_secret(&id).unwrap();
        assert_ne!(loaded.value, b"tok", "stored value must be DEK-ciphertext");
        let loaded_seal = storage
            .load_secret_seal(&id)
            .unwrap()
            .expect("seal present");
        assert_eq!(loaded_seal.epoch, 2);
        let plaintext = unseal_value(&loaded.value, &loaded_seal, &oprf_key).unwrap();
        assert_eq!(&plaintext[..], b"tok");

        // A plain (unsealed) secret reports no seal.
        let plain = SecretRecord::new("p".into(), SecretKind::Generic, b"v".to_vec()).unwrap();
        storage.store_secret(&plain).unwrap();
        assert!(storage.load_secret_seal(&plain.id).unwrap().is_none());

        // Deleting a sealed secret drops its seal row atomically too.
        storage.delete_secret(&id).unwrap();
        assert!(storage.load_secret(&id).is_err());
        assert!(storage.load_secret_seal(&id).unwrap().is_none());
    }

    #[test]
    fn overwriting_a_sealed_id_via_plain_store_clears_the_stale_seal() {
        use crate::secret::{seal_value, SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();
        let oprf_key = crypto::SecretKey::generate().unwrap();

        let mut rec = SecretRecord::new("s".into(), SecretKind::Generic, Vec::new()).unwrap();
        let id = rec.id;
        let (value_ct, seal) = seal_value(b"sealed", &oprf_key, hex::encode(id), 0).unwrap();
        rec.value = value_ct;
        storage.store_sealed_secret(&rec, &seal).unwrap();
        assert!(storage.load_secret_seal(&id).unwrap().is_some());

        // Overwrite the SAME id with a plain (unsealed) record: the stale seal must
        // be gone so `value` is read as plaintext, not ciphertext.
        let plain = SecretRecord {
            id,
            name: "s".into(),
            kind: SecretKind::Generic,
            value: b"now-plain".to_vec(),
            created_at: 0,
            updated_at: 0,
        };
        storage.store_secret(&plain).unwrap();
        assert!(storage.load_secret_seal(&id).unwrap().is_none());
        assert_eq!(storage.load_secret(&id).unwrap().value, b"now-plain");
    }

    #[test]
    fn store_sealed_secret_rejects_mismatched_oprf_id() {
        use crate::secret::{seal_value, SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();
        let oprf_key = crypto::SecretKey::generate().unwrap();

        let mut rec = SecretRecord::new("s".into(), SecretKind::Generic, Vec::new()).unwrap();
        // Seal built for a DIFFERENT id than the record it is stored against.
        let (value_ct, seal) = seal_value(b"v", &oprf_key, hex::encode([9u8; 32]), 0).unwrap();
        rec.value = value_ct;
        assert!(
            storage.store_sealed_secret(&rec, &seal).is_err(),
            "a seal whose oprf_id != record id must be rejected"
        );
    }

    #[test]
    fn secrets_get_distinct_random_ids() {
        use crate::secret::{SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();

        // The same title + value stored twice yields two rows: a secret has no
        // pubkey to derive a stable id from, so ids are random (see SecretRecord).
        let a = SecretRecord::new("dup".into(), SecretKind::Generic, b"same".to_vec()).unwrap();
        let b = SecretRecord::new("dup".into(), SecretKind::Generic, b"same".to_vec()).unwrap();
        assert_ne!(a.id, b.id);
        storage.store_secret(&a).unwrap();
        storage.store_secret(&b).unwrap();
        assert_eq!(storage.list_secrets().unwrap().len(), 2);
    }

    #[test]
    fn secrets_table_is_not_replicable() {
        // A password vault must never sync to public relays. `replicated_table`
        // fails loudly for "secrets" rather than silently allowing it.
        assert!(Storage::replicated_table("secrets").is_err());
    }

    #[test]
    fn test_storage_key_operations() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-keep");

        let storage = Storage::create(&path, "password", Argon2Params::TESTING).unwrap();

        let record = KeyRecord::new(
            crypto::random_bytes(),
            crate::keys::KeyType::Nostr,
            "test key".into(),
            vec![1, 2, 3, 4],
        );

        storage.store_key(&record).unwrap();

        let loaded = storage.load_key(&record.id).unwrap();
        assert_eq!(loaded.name, record.name);
        assert_eq!(loaded.pubkey, record.pubkey);

        let keys = storage.list_keys().unwrap();
        assert_eq!(keys.len(), 1);

        storage.delete_key(&record.id).unwrap();
        let keys = storage.list_keys().unwrap();
        assert_eq!(keys.len(), 0);
    }

    #[test]
    fn delete_key_persists_tombstone_across_reopen_until_cleared() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-keep");
        let record = KeyRecord::new(
            crypto::random_bytes(),
            crate::keys::KeyType::Nostr,
            "revoked".into(),
            vec![1, 2, 3, 4],
        );
        let record_id = hex::encode(record.id);

        {
            let storage = Storage::create(&path, "password", Argon2Params::TESTING).unwrap();
            storage.store_key(&record).unwrap();
            // No delete yet -> no outbox entry.
            assert!(storage.pending_tombstones().unwrap().is_empty());
            storage.delete_key(&record.id).unwrap();
            assert_eq!(
                storage.pending_tombstones().unwrap(),
                vec![("keys".to_string(), record_id.clone())]
            );
        }

        // Simulate a crash/restart: the tombstone must survive so the delete
        // still reaches a standby that never saw it.
        let mut storage = Storage::open(&path).unwrap();
        storage.unlock("password").unwrap();
        assert_eq!(
            storage.pending_tombstones().unwrap(),
            vec![("keys".to_string(), record_id.clone())]
        );

        // Once the delete is acknowledged by a relay, clearing drops it for good.
        storage.clear_pending_tombstone("keys", &record_id).unwrap();
        assert!(storage.pending_tombstones().unwrap().is_empty());
    }

    #[test]
    fn delete_missing_key_writes_no_tombstone() {
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();
        assert!(storage.delete_key(&[9u8; 32]).is_err());
        assert!(storage.pending_tombstones().unwrap().is_empty());
    }

    #[test]
    fn test_storage_rate_limiting() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-rate-limit");

        Storage::create(&path, "correctpass", Argon2Params::TESTING).unwrap();

        for _ in 0..5 {
            let mut storage = Storage::open(&path).unwrap();
            let result = storage.unlock("wrongpass");
            assert!(matches!(result, Err(KeepError::DecryptionFailed)));
        }

        // Bump the count higher so the delay (4s) won't expire during test
        // execution. Without this, the 1s delay at exactly 5 failures can
        // expire on slow CI (Windows) before the next attempt is counted.
        {
            let storage = Storage::open(&path).unwrap();
            let hmac_key = rate_limit::derive_hmac_key(&storage.header.salt);
            rate_limit::set_attempts_for_tests(&path, &hmac_key, 7);
        }

        let mut storage = Storage::open(&path).unwrap();
        let result = storage.unlock("wrongpass");
        assert!(matches!(result, Err(KeepError::RateLimited(_))));
    }

    #[test]
    fn test_storage_rate_limit_resets_on_success() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test-rate-limit-reset");

        Storage::create(&path, "correctpass", Argon2Params::TESTING).unwrap();

        for _ in 0..4 {
            let mut storage = Storage::open(&path).unwrap();
            let _ = storage.unlock("wrongpass");
        }

        {
            let mut storage = Storage::open(&path).unwrap();
            storage.unlock("correctpass").unwrap();
        }

        for _ in 0..4 {
            let mut storage = Storage::open(&path).unwrap();
            let result = storage.unlock("wrongpass");
            assert!(matches!(result, Err(KeepError::DecryptionFailed)));
        }
    }

    #[test]
    fn test_storage_with_memory_backend() {
        use crate::backend::MemoryBackend;

        let dir = tempdir().unwrap();
        let path = dir.path().join("test-mem-backend");

        let backend = Box::new(MemoryBackend::new());
        let storage =
            Storage::create_with_backend(&path, "password", Argon2Params::TESTING, backend)
                .unwrap();
        assert!(storage.is_unlocked());

        let record = KeyRecord::new(
            crypto::random_bytes(),
            crate::keys::KeyType::Nostr,
            "mem test key".into(),
            vec![1, 2, 3, 4],
        );

        storage.store_key(&record).unwrap();
        let loaded = storage.load_key(&record.id).unwrap();
        assert_eq!(loaded.name, record.name);

        let keys = storage.list_keys().unwrap();
        assert_eq!(keys.len(), 1);
    }

    #[derive(Default)]
    struct RecordingPublisher {
        records: std::sync::Mutex<Vec<(String, String)>>,
        deletes: std::sync::Mutex<Vec<(String, String)>>,
        last_bytes: std::sync::Mutex<Vec<u8>>,
    }
    impl StatePublisher for RecordingPublisher {
        fn on_record(&self, table: &str, record_id: &str, encrypted: &[u8]) {
            self.records
                .lock()
                .unwrap()
                .push((table.into(), record_id.into()));
            *self.last_bytes.lock().unwrap() = encrypted.to_vec();
        }
        fn on_delete(&self, table: &str, record_id: &str) {
            self.deletes
                .lock()
                .unwrap()
                .push((table.into(), record_id.into()));
        }
    }

    #[test]
    fn apply_replicated_record_round_trips_and_rejects_nonreplicable_tables() {
        use crate::backend::MemoryBackend;

        let dir = tempdir().unwrap();
        let path = dir.path().join("test-apply");
        let backend = Box::new(MemoryBackend::new());
        let storage =
            Storage::create_with_backend(&path, "password", Argon2Params::TESTING, backend)
                .unwrap();

        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());

        let record = KeyRecord::new(
            crypto::random_bytes(),
            crate::keys::KeyType::Nostr,
            "replicated".into(),
            vec![7, 7, 7],
        );
        // Store, capture the exact bytes the publisher shipped, then delete so the vault no longer has
        // the record locally.
        storage.store_key(&record).unwrap();
        let encrypted = publisher.last_bytes.lock().unwrap().clone();
        storage.delete_key(&record.id).unwrap();
        assert!(storage.load_key(&record.id).is_err());

        // Applying the replicated bytes reconstructs a loadable record (same vault key decrypts them).
        storage
            .apply_replicated_record("keys", &hex::encode(record.id), &encrypted, 1, 1_000_000)
            .unwrap();
        assert_eq!(storage.load_key(&record.id).unwrap().name, "replicated");

        // A non-replicable table (shares / node-local / unknown) is refused, so a peer cannot write it.
        assert!(storage
            .apply_replicated_record("shares", &hex::encode(record.id), &encrypted, 1, 1_000_000)
            .is_err());
        assert!(storage
            .apply_replicated_record("bogus", &hex::encode(record.id), &encrypted, 1, 1_000_000)
            .is_err());

        // A descriptor key of the wrong length is refused: the listing/lookup path fails closed on any
        // non-36-byte descriptor row, so accepting one would poison list_descriptors for the vault.
        assert!(storage
            .apply_replicated_record(
                "descriptors",
                &hex::encode([0u8; 20]),
                &encrypted,
                1,
                1_000_000
            )
            .is_err());
        assert!(storage
            .apply_replicated_delete("descriptors", &hex::encode([0u8; 20]), 1, 1_000_000)
            .is_err());
        // A correctly-sized 36-byte descriptor key is accepted.
        assert!(storage
            .apply_replicated_record(
                "descriptors",
                &hex::encode([0u8; 36]),
                &encrypted,
                1,
                1_000_000
            )
            .is_ok());

        // A replicated delete removes it, and never echoes to the publisher: the only recorded delete
        // is the earlier real delete_key, not this apply.
        let deletes_before = publisher.deletes.lock().unwrap().len();
        storage
            .apply_replicated_delete("keys", &hex::encode(record.id), 2, 1_000_000)
            .unwrap();
        assert!(storage.load_key(&record.id).is_err());
        assert_eq!(publisher.deletes.lock().unwrap().len(), deletes_before);
    }

    #[test]
    fn replicated_apply_rejects_stale_created_at() {
        // The rollback guard: an event not strictly newer than the highest applied for its d-tag is
        // ignored, so an untrusted relay cannot replay a stale record/delete to roll a standby back.
        // created_at is the SIGNED event timestamp and cannot be forged to look newer.
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "passwordX", Argon2Params::TESTING).unwrap();

        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());
        let mk = |name: &str| {
            KeyRecord::new(
                [9u8; 32],
                crate::keys::KeyType::Nostr,
                name.into(),
                vec![1, 2, 3],
            )
        };
        storage.store_key(&mk("v1")).unwrap();
        let enc_v1 = publisher.last_bytes.lock().unwrap().clone();
        storage.store_key(&mk("v2")).unwrap();
        let enc_v2 = publisher.last_bytes.lock().unwrap().clone();
        let id = hex::encode([9u8; 32]);

        // Apply v2 at created_at=100.
        assert_eq!(
            storage
                .apply_replicated_record("keys", &id, &enc_v2, 100, 1_000_000)
                .unwrap(),
            ReplicatedApply::Applied
        );
        assert_eq!(storage.load_key(&[9u8; 32]).unwrap().name, "v2");

        // An older replay is rejected and does NOT roll the record back to v1.
        assert_eq!(
            storage
                .apply_replicated_record("keys", &id, &enc_v1, 50, 1_000_000)
                .unwrap(),
            ReplicatedApply::IgnoredStale
        );
        assert_eq!(storage.load_key(&[9u8; 32]).unwrap().name, "v2");
        // The SAME created_at is also rejected (idempotent, no rollback).
        assert_eq!(
            storage
                .apply_replicated_record("keys", &id, &enc_v1, 100, 1_000_000)
                .unwrap(),
            ReplicatedApply::IgnoredStale
        );
        assert_eq!(storage.load_key(&[9u8; 32]).unwrap().name, "v2");

        // A strictly-newer delete IS applied, and a stale record cannot resurrect the deleted row.
        assert_eq!(
            storage
                .apply_replicated_delete("keys", &id, 200, 1_000_000)
                .unwrap(),
            ReplicatedApply::Applied
        );
        assert!(storage.load_key(&[9u8; 32]).is_err());
        assert_eq!(
            storage
                .apply_replicated_record("keys", &id, &enc_v1, 150, 1_000_000)
                .unwrap(),
            ReplicatedApply::IgnoredStale
        );
        assert!(storage.load_key(&[9u8; 32]).is_err());
    }

    #[test]
    fn replicated_apply_rejects_implausibly_future_created_at() {
        // A validly-signed event (would require the cluster key) with created_at far in the future must
        // be rejected and must NOT advance the mark, or it would freeze the record forever (GH #708).
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "passwordF", Argon2Params::TESTING).unwrap();
        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());
        storage
            .store_key(&KeyRecord::new(
                [3u8; 32],
                crate::keys::KeyType::Nostr,
                "x".into(),
                vec![1],
            ))
            .unwrap();
        let enc = publisher.last_bytes.lock().unwrap().clone();
        let id = hex::encode([3u8; 32]);
        let now = 1_000_000u64;

        // Far-future (now + ~1 year) and u64::MAX are rejected without persisting a mark.
        for future in [now + 31_536_000, u64::MAX] {
            assert_eq!(
                storage
                    .apply_replicated_record("keys", &id, &enc, future, now)
                    .unwrap(),
                ReplicatedApply::RejectedFuture
            );
            assert_eq!(storage.state_version("keys", &id).unwrap(), None);
        }
        // The poison did not freeze the record: a legitimate near-now event still applies, and the
        // boundary (now + margin) is accepted.
        assert_eq!(
            storage
                .apply_replicated_record("keys", &id, &enc, now, now)
                .unwrap(),
            ReplicatedApply::Applied
        );
        assert_eq!(
            storage
                .apply_replicated_record("keys", &id, &enc, now + MAX_FUTURE_SKEW_SECS, now)
                .unwrap(),
            ReplicatedApply::Applied
        );
    }

    #[test]
    fn snapshot_replicable_records_matches_publisher_hook() {
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "password", Argon2Params::TESTING).unwrap();
        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());

        let rec = KeyRecord::new(
            [7u8; 32],
            crate::keys::KeyType::Nostr,
            "snap".into(),
            vec![9, 8, 7],
        );
        storage.store_key(&rec).unwrap();

        // The write-time hook and the startup snapshot must agree on (table, id, bytes) exactly, or a
        // snapshot-published record would land under a different d-tag than the hook's and fail to
        // supersede it on the standby.
        let hook_id = hex::encode(rec.id);
        let hook_bytes = publisher.last_bytes.lock().unwrap().clone();

        let snap = storage.snapshot_replicable_records().unwrap();
        let entry = snap
            .iter()
            .find(|(t, id, _)| *t == "keys" && *id == hook_id)
            .expect("snapshot must include the stored key");
        assert_eq!(
            entry.2, hook_bytes,
            "snapshot bytes must equal the hook's on_record bytes"
        );
        // Exactly one record was stored, so empty tables contribute no phantom rows.
        assert_eq!(snap.len(), 1);
    }

    #[test]
    fn password_matches_is_rate_limit_free() {
        let dir = tempdir().unwrap();
        let storage = Storage::create(
            &dir.path().join("v"),
            "rightpassword",
            Argon2Params::TESTING,
        )
        .unwrap();

        // Correct classification: right password matches, wrong password does not.
        assert!(storage.password_matches("rightpassword").unwrap());
        assert!(!storage.password_matches("wrongpassword").unwrap());

        // Hammer wrong passwords well past MAX_ATTEMPTS (5): password_matches must
        // record no failures, so the rate limiter never trips. If it did, the real
        // verify below would return RateLimited before decrypting.
        for _ in 0..8 {
            assert!(!storage.password_matches("nope").unwrap());
        }
        assert!(
            storage.verify_password("rightpassword").is_ok(),
            "password_matches must not touch the rate limiter (a pre-flight check cannot self-lock the vault)"
        );
    }

    #[test]
    fn state_version_is_per_record_not_global() {
        // The publisher seeds each d-tag's floor from its OWN mark, so verify the getter returns
        // per-record marks: a quiet record is not inflated to a busier record's timestamp.
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "passwordP", Argon2Params::TESTING).unwrap();
        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());
        storage
            .store_key(&KeyRecord::new(
                [1u8; 32],
                crate::keys::KeyType::Nostr,
                "a".into(),
                vec![1],
            ))
            .unwrap();
        let enc = publisher.last_bytes.lock().unwrap().clone();
        let a = hex::encode([1u8; 32]);
        let b = hex::encode([2u8; 32]);

        assert_eq!(storage.state_version("keys", &a).unwrap(), None);
        storage
            .apply_replicated_record("keys", &a, &enc, 100, 1_000_000)
            .unwrap();
        storage
            .apply_replicated_record("keys", &b, &enc, 500, 1_000_000)
            .unwrap();
        // Record a's mark stays 100 even though b was applied at 500 (no global-max contamination).
        assert_eq!(storage.state_version("keys", &a).unwrap(), Some(100));
        assert_eq!(storage.state_version("keys", &b).unwrap(), Some(500));
    }

    #[test]
    fn apply_replicated_record_fails_closed_on_corrupt_high_water_mark() {
        // A non-8-byte high-water-mark cannot be decoded to a u64: the guard must propagate the decode
        // error (fail closed) rather than silently treating it as first-sync and applying the event.
        let dir = tempdir().unwrap();
        let storage =
            Storage::create(&dir.path().join("v"), "passwordX", Argon2Params::TESTING).unwrap();

        let record = KeyRecord::new(
            [3u8; 32],
            crate::keys::KeyType::Nostr,
            "corrupt".into(),
            vec![1, 2, 3],
        );
        let id = hex::encode([3u8; 32]);
        let vkey = Storage::state_version_key(KEYS_TABLE, &[3u8; 32]);
        storage
            .backend
            .as_ref()
            .unwrap()
            .put(STATE_VERSIONS_TABLE, &vkey, &[1, 2, 3])
            .unwrap();

        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());
        storage.store_key(&record).unwrap();
        let encrypted = publisher.last_bytes.lock().unwrap().clone();
        storage.delete_key(&record.id).unwrap();

        let err = storage
            .apply_replicated_record("keys", &id, &encrypted, 100, 1_000_000)
            .unwrap_err();
        assert!(
            matches!(&err, KeepError::Other(m) if m == "corrupt keep-state version high-water-mark"),
            "got {err:?}"
        );
    }

    #[test]
    fn shared_data_key_cross_decrypts_across_vaults() {
        // Two independent vaults with DIFFERENT passwords but the SAME seeded data key: a record
        // encrypted by one must decrypt in the other. This is the cluster invariant keep-state
        // replication relies on (the standby reads what the active shipped).
        let shared: Zeroizing<[u8; 32]> = Zeroizing::new(crypto::random_bytes());
        let dir = tempdir().unwrap();

        let a = Storage::create_with_shared_data_key(
            &dir.path().join("a"),
            "passwordA",
            Argon2Params::TESTING,
            shared.clone(),
        )
        .unwrap();
        let b = Storage::create_with_shared_data_key(
            &dir.path().join("b"),
            "differentB",
            Argon2Params::TESTING,
            shared.clone(),
        )
        .unwrap();

        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        a.set_state_publisher(publisher.clone());

        let record = KeyRecord::new(
            crypto::random_bytes(),
            crate::keys::KeyType::Nostr,
            "shared".into(),
            vec![1, 2, 3],
        );
        a.store_key(&record).unwrap();
        let encrypted = publisher.last_bytes.lock().unwrap().clone();

        b.apply_replicated_record("keys", &hex::encode(record.id), &encrypted, 1, 1_000_000)
            .unwrap();
        assert_eq!(b.load_key(&record.id).unwrap().name, "shared");

        // Sanity: WITHOUT the shared key, a third vault cannot decrypt the same bytes.
        let c = Storage::create(&dir.path().join("c"), "passwordC", Argon2Params::TESTING).unwrap();
        c.apply_replicated_record("keys", &hex::encode(record.id), &encrypted, 1, 1_000_000)
            .unwrap();
        assert!(c.load_key(&record.id).is_err());
    }

    #[test]
    fn state_publisher_fires_on_key_writes() {
        use crate::backend::MemoryBackend;

        let dir = tempdir().unwrap();
        let path = dir.path().join("test-publish");
        let backend = Box::new(MemoryBackend::new());
        let storage =
            Storage::create_with_backend(&path, "password", Argon2Params::TESTING, backend)
                .unwrap();

        let publisher = std::sync::Arc::new(RecordingPublisher::default());
        storage.set_state_publisher(publisher.clone());

        let record = KeyRecord::new(
            crypto::random_bytes(),
            crate::keys::KeyType::Nostr,
            "k".into(),
            vec![1, 2, 3],
        );
        storage.store_key(&record).unwrap();
        storage.delete_key(&record.id).unwrap();

        // The write hook fires with the record's table + hex id; the encrypted-bytes payload is the
        // same bytes stored (asserted non-empty). Shares are intentionally NOT hooked (per-node, per
        // the qmc design), which is enforced by construction: store_share carries no notify call.
        let records = publisher.records.lock().unwrap();
        let deletes = publisher.deletes.lock().unwrap();
        assert_eq!(*records, vec![("keys".to_string(), hex::encode(record.id))]);
        assert_eq!(*deletes, vec![("keys".to_string(), hex::encode(record.id))]);
    }

    #[test]
    fn test_header_rejects_malicious_argon2_params() {
        let valid_header = Header::new(Argon2Params::TESTING).unwrap();
        let valid_bytes = valid_header.to_bytes();

        Header::from_bytes(&valid_bytes).expect("valid header should parse");

        let mut bad_memory_high = valid_bytes;
        bad_memory_high[116..120].copy_from_slice(&u32::MAX.to_le_bytes());
        match Header::from_bytes(&bad_memory_high) {
            Err(e) => assert!(e.to_string().contains("memory")),
            Ok(_) => panic!("expected error for extreme memory"),
        }

        let mut bad_memory_low = valid_bytes;
        bad_memory_low[116..120].copy_from_slice(&0u32.to_le_bytes());
        assert!(Header::from_bytes(&bad_memory_low).is_err());

        let mut bad_iterations_high = valid_bytes;
        bad_iterations_high[120..124].copy_from_slice(&u32::MAX.to_le_bytes());
        match Header::from_bytes(&bad_iterations_high) {
            Err(e) => assert!(e.to_string().contains("iterations")),
            Ok(_) => panic!("expected error for extreme iterations"),
        }

        let mut bad_iterations_low = valid_bytes;
        bad_iterations_low[120..124].copy_from_slice(&0u32.to_le_bytes());
        assert!(Header::from_bytes(&bad_iterations_low).is_err());

        let mut bad_parallelism_high = valid_bytes;
        bad_parallelism_high[124..128].copy_from_slice(&u32::MAX.to_le_bytes());
        match Header::from_bytes(&bad_parallelism_high) {
            Err(e) => assert!(e.to_string().contains("parallelism")),
            Ok(_) => panic!("expected error for extreme parallelism"),
        }

        let mut bad_parallelism_low = valid_bytes;
        bad_parallelism_low[124..128].copy_from_slice(&0u32.to_le_bytes());
        assert!(Header::from_bytes(&bad_parallelism_low).is_err());
    }

    #[test]
    fn proxy_config_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test-keep");
        let storage = Storage::create(&path, "testpassword", Default::default()).unwrap();

        let config = ProxyConfig {
            enabled: true,
            port: 9051,
        };
        storage.set_proxy_config(&config).unwrap();
        let loaded = storage.get_proxy_config().unwrap();
        assert!(loaded.enabled);
        assert_eq!(loaded.port, 9051);
    }

    #[test]
    fn proxy_config_default_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test-keep");
        let storage = Storage::create(&path, "testpassword", Default::default()).unwrap();

        let loaded = storage.get_proxy_config().unwrap();
        assert!(!loaded.enabled);
        assert_eq!(loaded.port, 9050);
    }

    #[test]
    fn relay_config_bunker_relays_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test-keep");
        let storage = Storage::create(&path, "testpassword", Default::default()).unwrap();

        let key = [1u8; 32];
        let mut config = RelayConfig::new(key);
        config.bunker_relays = vec!["wss://relay.nsec.app/".into()];
        storage.store_relay_config(&config).unwrap();

        let loaded = storage.get_relay_config(&key).unwrap().unwrap();
        assert_eq!(loaded.bunker_relays, vec!["wss://relay.nsec.app/"]);
    }

    #[test]
    fn relay_config_bunker_relays_backward_compat() {
        let json = r#"{"group_pubkey":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"frost_relays":[],"profile_relays":[]}"#;
        let config: RelayConfig = serde_json::from_str(json).unwrap();
        assert!(config.bunker_relays.is_empty());
    }

    #[test]
    fn relay_config_peer_policies_backward_compat() {
        let json = r#"{"group_pubkey":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"frost_relays":[],"profile_relays":[]}"#;
        let config: RelayConfig = serde_json::from_str(json).unwrap();
        assert!(config.peer_policies.is_empty());
    }

    #[test]
    fn relay_config_reads_kfp_v1_peer_policies_for_migration() {
        let json = format!(
            r#"{{"group_pubkey":[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"frost_relays":[],"profile_relays":[],"peer_policies":[{{"pubkey_hex":"{}","allow_send":false,"allow_receive":true}}]}}"#,
            "AB".repeat(32)
        );
        let config: RelayConfig = serde_json::from_str(&json).unwrap();
        assert!(config.peer_policies.is_empty());
        assert_eq!(config.kfp_v1_peer_policies.len(), 1);

        let config = config.normalize().unwrap();
        assert_eq!(config.kfp_v1_peer_policies[0].pubkey_hex, "ab".repeat(32));

        let mut migrated = config;
        migrated.kfp_v1_peer_policies.clear();
        let written = serde_json::to_value(&migrated).unwrap();
        assert!(written.get("peer_policies").is_none());
        assert!(written.get("share_peer_policies").is_some());
    }

    #[test]
    fn relay_config_normalize_keeps_one_policy_per_share_index() {
        use crate::relay::PeerPolicyEntry;

        let mut config = RelayConfig::new([2u8; 32]);
        for allow_send in [false, true] {
            config.peer_policies.push(PeerPolicyEntry {
                share_index: 3,
                allow_send,
                allow_receive: true,
            });
        }
        let config = config.normalize().unwrap();
        assert_eq!(config.peer_policies.len(), 1);
        assert!(!config.peer_policies[0].allow_send);

        let mut zero = RelayConfig::new([2u8; 32]);
        zero.peer_policies.push(PeerPolicyEntry {
            share_index: 0,
            allow_send: true,
            allow_receive: true,
        });
        assert!(zero.normalize().is_err());
    }

    #[test]
    fn relay_config_peer_policies_roundtrip() {
        use crate::relay::PeerPolicyEntry;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test-keep");
        let storage = Storage::create(&path, "testpassword", Default::default()).unwrap();

        let mut config = RelayConfig::new([2u8; 32]);
        config.peer_policies.push(PeerPolicyEntry {
            share_index: 2,
            allow_send: false,
            allow_receive: true,
        });
        storage.store_relay_config(&config).unwrap();

        let loaded = storage.get_relay_config(&[2u8; 32]).unwrap().unwrap();
        assert_eq!(loaded.peer_policies.len(), 1);
        assert_eq!(loaded.peer_policies[0].share_index, 2);
        assert!(!loaded.peer_policies[0].allow_send);
        assert!(loaded.peer_policies[0].allow_receive);
    }

    #[test]
    fn global_relay_key_sentinel() {
        use crate::relay::GLOBAL_RELAY_KEY;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test-keep");
        let storage = Storage::create(&path, "testpassword", Default::default()).unwrap();

        let global = RelayConfig::new_global();
        storage.store_relay_config(&global).unwrap();

        let loaded = storage
            .get_relay_config(&GLOBAL_RELAY_KEY)
            .unwrap()
            .unwrap();
        assert!(!loaded.frost_relays.is_empty());
        assert_eq!(loaded.group_pubkey, GLOBAL_RELAY_KEY);
    }
}
