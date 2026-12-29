// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! Portable encrypted vault backup and restore.

use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::audit::{AuditEntry, AuditLog};
use crate::crypto::{self, Argon2Params, EncryptedData, NONCE_SIZE, SALT_SIZE};
use crate::entropy;
use crate::error::{KeepError, Result};
use crate::frost::StoredShare;
use crate::keys::{KeyRecord, KeyType};
use crate::relay::RelayConfig;
use crate::secret::{SecretKind, SecretRecord};
use crate::storage::ProxyConfig;
use crate::wallet::{KeyHealthStatus, WalletDescriptor};
use crate::Keep;

fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(
        hex::decode(hex_str).map_err(|e| KeepError::Other(format!("hex decode {label}: {e}")))?,
    );
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        KeepError::InvalidInput(format!(
            "invalid {label} length: {} (expected 32)",
            bytes.len()
        ))
    })
}

const MAGIC: &[u8; 8] = b"KEEPBACK";
/// Backup format version when no share carries a wallet chaincode.
const VERSION: u16 = 1;
/// Backup format version that adds `BackupShare::wallet_chaincode`. Written
/// only when a share has one, so a client that predates the field refuses the
/// backup rather than restoring the share without it. Its body is encrypted
/// with the header as associated data, so relabeling it as version 1 fails
/// decryption.
const VERSION_CHAINCODE: u16 = 2;
/// Offset of the body nonce in the header.
const HEADER_NONCE_OFFSET: usize = 56;

fn backup_version(shares: &[BackupShare]) -> u16 {
    if shares.iter().any(|s| s.wallet_chaincode.is_some()) {
        VERSION_CHAINCODE
    } else {
        VERSION
    }
}
const HEADER_SIZE: usize = 224;
/// Minimum passphrase length for backup encryption.
pub const MIN_PASSPHRASE_LEN: usize = 8;

/// Maximum backup file size (64 MiB).
pub const MAX_BACKUP_SIZE: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct VaultBackup {
    version: u16,
    created_at: String,
    keys: Vec<BackupKey>,
    shares: Vec<BackupShare>,
    wallet_descriptors: Vec<WalletDescriptor>,
    relay_configs: Vec<RelayConfig>,
    health_statuses: Vec<KeyHealthStatus>,
    config: BackupConfig,
    /// Decrypted audit entries from the source vault. Re-encrypted under
    /// the restored vault's new data key on restore; the hash chain is
    /// re-derived from a fresh root, so individual entry hashes will
    /// differ from the source but the timeline of events is preserved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    audit_entries: Vec<AuditEntry>,
    /// Arbitrary secrets (passwords, API tokens, notes). `#[serde(default)]` so
    /// a backup written before this field existed restores with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    secrets: Vec<BackupSecret>,
}

/// A key entry in a backup file.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct BackupKey {
    /// Hex-encoded public key.
    pub pubkey: String,
    /// Key type string (e.g. "Nostr", "Bitcoin").
    pub key_type: String,
    /// Human-readable name.
    pub name: String,
    /// Unix timestamp when the key was created.
    pub created_at: i64,
    /// Unix timestamp when the key was last used.
    pub last_used: Option<i64>,
    /// Number of signatures produced.
    pub sign_count: u64,
    /// Hex-encoded secret key bytes.
    pub secret: String,
}

/// A FROST share entry in a backup file.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct BackupShare {
    /// Share identifier index.
    pub identifier: u16,
    /// Signing threshold.
    pub threshold: u16,
    /// Total number of shares.
    pub total_shares: u16,
    /// Hex-encoded group public key.
    pub group_pubkey: String,
    /// Human-readable name.
    pub name: String,
    /// Unix timestamp when the share was created.
    pub created_at: i64,
    /// Unix timestamp when the share was last used.
    pub last_used: Option<i64>,
    /// Number of signatures produced.
    pub sign_count: u64,
    /// Whether this share has been backed up.
    #[serde(default)]
    pub did_backup: bool,
    /// Hex-encoded serialized key package.
    pub key_package: String,
    /// Hex-encoded serialized public key package.
    pub pubkey_package: String,
    /// FROST ciphersuite of this share.
    ///
    /// Defaults to `Secp256k1Tr` so backups written before this field existed
    /// restore unchanged.
    #[serde(default)]
    #[zeroize(skip)]
    pub ciphersuite: crate::frost::Ciphersuite,
    /// C1 (§3): hex-encoded per-group signing subkey secret, carried in the same
    /// backup unit as the share so a restore can prove group membership. Absent
    /// for shares predating the roster→subkey change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_subkey_secret: Option<String>,
    /// Hex-encoded wallet chaincode of the group. Absent for groups that use
    /// the legacy chaincode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_chaincode: Option<String>,
}

/// Configuration stored in a backup file.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BackupConfig {
    /// Whether the kill switch is enabled.
    pub kill_switch: bool,
    /// Optional proxy configuration.
    pub proxy: Option<ProxyConfig>,
}

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupKey")
            .field("pubkey", &self.pubkey)
            .field("key_type", &self.key_type)
            .field("name", &self.name)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for BackupShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupShare")
            .field("identifier", &self.identifier)
            .field("group_pubkey", &self.group_pubkey)
            .field("name", &self.name)
            .field("key_package", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// A secret entry (password, API token, note) in a backup file. Omitting these
/// from backups would be silent data loss, so a full-vault backup includes them.
/// The backup file is itself passphrase-encrypted; `name` and `value` are also
/// scrubbed from memory on drop and never printed.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct BackupSecret {
    /// Hex-encoded 32-byte secret id (preserved so the restored row keeps its identity).
    #[zeroize(skip)]
    pub id: String,
    /// Human-readable title.
    pub name: String,
    /// Secret kind string (e.g. "Password", "ApiToken").
    #[zeroize(skip)]
    pub kind: String,
    /// Hex-encoded plaintext secret value.
    pub value: String,
    /// Unix timestamp when the secret was created.
    #[zeroize(skip)]
    pub created_at: i64,
    /// Unix timestamp of the last update.
    #[zeroize(skip)]
    pub updated_at: i64,
    /// Present only for a threshold-sealed secret: the wrapped DEK + OPRF params.
    /// When present, `value` is the DEK-CIPHERTEXT (hex), not plaintext, and the
    /// value stays gated behind the OPRF quorum after restore (the OPRF root is
    /// never in a backup). `#[serde(default)]` so older backups decode as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<BackupSeal>,
}

/// Threshold seal carried in a backup: the wrapped DEK plus the OPRF params
/// needed to re-derive the unwrapping key. Only ciphertext/params, never
/// plaintext, so a backup never contains a threshold secret's value in the clear.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct BackupSeal {
    /// Hex-encoded wrapped DEK (the per-secret key encrypted under the OPRF key).
    pub wrapped_dek: String,
    /// OPRF domain-separation label (hex secret id).
    #[zeroize(skip)]
    pub oprf_id: String,
    /// OPRF epoch (rotation counter for the derived key).
    #[zeroize(skip)]
    pub epoch: u32,
}

impl std::fmt::Debug for BackupSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupSecret")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &"[REDACTED]")
            .field("value", &"[REDACTED]")
            .field("sealed", &self.seal.is_some())
            .finish()
    }
}

/// Summary information about a backup file.
#[derive(Debug, Clone)]
pub struct BackupInfo {
    /// Number of keys in the backup.
    pub key_count: usize,
    /// Number of FROST shares in the backup.
    pub share_count: usize,
    /// Number of wallet descriptors in the backup.
    pub descriptor_count: usize,
    /// ISO-8601 timestamp when the backup was created.
    pub created_at: String,
    /// Size of the backup file in bytes.
    pub file_size: usize,
}

/// Decrypted backup data with all vault contents.
pub struct DecryptedBackup {
    /// Standalone keys.
    pub keys: Vec<BackupKey>,
    /// FROST shares.
    pub shares: Vec<BackupShare>,
    /// Wallet descriptors.
    pub wallet_descriptors: Vec<WalletDescriptor>,
    /// Relay configurations.
    pub relay_configs: Vec<RelayConfig>,
    /// Key health statuses.
    pub health_statuses: Vec<KeyHealthStatus>,
    /// Backup configuration (kill switch, proxy).
    pub config: BackupConfig,
    /// Decrypted audit entries from the source vault.
    pub audit_entries: Vec<AuditEntry>,
    /// Arbitrary secrets (passwords, API tokens, notes).
    pub secrets: Vec<BackupSecret>,
    /// ISO-8601 timestamp when the backup was created.
    pub created_at: String,
}

impl Drop for DecryptedBackup {
    fn drop(&mut self) {
        self.keys.zeroize();
        self.shares.zeroize();
        self.secrets.zeroize();
    }
}

fn key_type_to_string(kt: &KeyType) -> String {
    match kt {
        KeyType::Nostr => "Nostr".into(),
        KeyType::Bitcoin => "Bitcoin".into(),
        KeyType::FrostShare => "FrostShare".into(),
    }
}

fn string_to_key_type(s: &str) -> Result<KeyType> {
    match s {
        "Nostr" => Ok(KeyType::Nostr),
        "Bitcoin" => Ok(KeyType::Bitcoin),
        "FrostShare" => Ok(KeyType::FrostShare),
        other => Err(KeepError::InvalidInput(format!(
            "unknown key type: {other}"
        ))),
    }
}

fn secret_kind_to_string(k: SecretKind) -> String {
    match k {
        SecretKind::Password => "Password".into(),
        SecretKind::ApiToken => "ApiToken".into(),
        SecretKind::Note => "Note".into(),
        SecretKind::Generic => "Generic".into(),
        SecretKind::SshKey => "SshKey".into(),
    }
}

fn string_to_secret_kind(s: &str) -> Result<SecretKind> {
    match s {
        "Password" => Ok(SecretKind::Password),
        "ApiToken" => Ok(SecretKind::ApiToken),
        "Note" => Ok(SecretKind::Note),
        "Generic" => Ok(SecretKind::Generic),
        "SshKey" => Ok(SecretKind::SshKey),
        other => Err(KeepError::InvalidInput(format!(
            "unknown secret kind: {other}"
        ))),
    }
}

/// Create an encrypted backup from pre-gathered data.
#[allow(clippy::too_many_arguments)]
pub fn create_backup_from_data(
    keys: Vec<BackupKey>,
    shares: Vec<BackupShare>,
    wallet_descriptors: Vec<WalletDescriptor>,
    relay_configs: Vec<RelayConfig>,
    health_statuses: Vec<KeyHealthStatus>,
    config: BackupConfig,
    audit_entries: Vec<AuditEntry>,
    passphrase: &str,
) -> Result<Vec<u8>> {
    check_key_secrets(&keys)?;
    check_share_chaincodes(&shares, &wallet_descriptors)?;
    // External callers (e.g. keep-mobile) that do not hold a secret store back up
    // no secrets. The full-vault `create_backup` path threads them in explicitly.
    let backup = VaultBackup {
        version: backup_version(&shares),
        created_at: chrono::Utc::now().to_rfc3339(),
        keys,
        shares,
        wallet_descriptors,
        relay_configs,
        health_statuses,
        config,
        audit_entries,
        secrets: Vec::new(),
    };
    encode_backup(&backup, passphrase)
}

/// Passphrase-check, serialize, Argon2-derive, and encrypt a [`VaultBackup`] into
/// the on-disk backup format. Shared by [`create_backup_from_data`] and
/// [`create_backup`] so the header/encryption layout stays in one place.
fn encode_backup(backup: &VaultBackup, passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(KeepError::InvalidInput(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} characters"
        )));
    }

    let mut json_bytes = serde_json::to_vec(backup)
        .map_err(|e| KeepError::Other(format!("backup serialization failed: {e}")))?;

    let salt: [u8; SALT_SIZE] = entropy::try_random_bytes()?;
    let params = Argon2Params::DEFAULT;
    let key = crypto::derive_key(passphrase.as_bytes(), &salt, params)?;

    let mut header = [0u8; HEADER_SIZE];
    header[0..8].copy_from_slice(MAGIC);
    header[8..10].copy_from_slice(&backup.version.to_le_bytes());
    header[10..12].copy_from_slice(&0u16.to_le_bytes());
    header[12..44].copy_from_slice(&salt);
    header[44..48].copy_from_slice(&params.memory_kib.to_le_bytes());
    header[48..52].copy_from_slice(&params.iterations.to_le_bytes());
    header[52..56].copy_from_slice(&params.parallelism.to_le_bytes());

    let encrypted = if backup.version == VERSION {
        crypto::encrypt(&json_bytes, &key)
    } else {
        crypto::encrypt_with_aad(&json_bytes, &header_aad(&header), &key)
    };
    json_bytes.zeroize();
    let encrypted = encrypted?;
    header[HEADER_NONCE_OFFSET..HEADER_NONCE_OFFSET + NONCE_SIZE].copy_from_slice(&encrypted.nonce);

    let mut output = Vec::with_capacity(HEADER_SIZE + encrypted.ciphertext.len());
    output.extend_from_slice(&header);
    output.extend_from_slice(&encrypted.ciphertext);

    Ok(output)
}

/// The header bytes other than the body nonce, which the AEAD binds itself.
fn header_aad(header: &[u8]) -> Vec<u8> {
    let mut aad = header[..HEADER_NONCE_OFFSET].to_vec();
    aad.extend_from_slice(&header[HEADER_NONCE_OFFSET + NONCE_SIZE..HEADER_SIZE]);
    aad
}

/// Refuse a backup holding a key whose secret is not 32 bytes of hex, which
/// restore could not write.
fn check_key_secrets(keys: &[BackupKey]) -> Result<()> {
    for key in keys {
        Zeroizing::new(decode_hex_32(&key.secret, "secret")?);
    }
    Ok(())
}

/// Refuse a backup in which shares of one group disagree on the wallet
/// chaincode, or in which a wallet version of a group it holds shares of is on
/// a chain that is neither the shares' nor the group's legacy chain, or in
/// which any wallet version names another chain for change than for receive,
/// a watch-only one included. A group migrating off the legacy
/// chain holds versions on both, which signing supports, and no write path
/// stores anything else for a group with shares. A key is a vault key here,
/// not a share, so it puts no chain on its group: keep-mobile, which restores
/// it as a 1-of-1 share, holds it to the legacy chain itself.
fn check_share_chaincodes(shares: &[BackupShare], descriptors: &[WalletDescriptor]) -> Result<()> {
    let mut chaincodes: std::collections::HashMap<[u8; 32], Zeroizing<Option<[u8; 32]>>> =
        std::collections::HashMap::new();
    // Only secp256k1 shares are restored as the group's wallet shares, so an
    // Ed25519 share naming a group says nothing of its wallet chain.
    for share in shares
        .iter()
        .filter(|s| s.ciphersuite == crate::frost::Ciphersuite::Secp256k1Tr)
    {
        let group = decode_hex_32(&share.group_pubkey, "group pubkey")?;
        let chaincode = Zeroizing::new(
            share
                .wallet_chaincode
                .as_deref()
                .map(|s| decode_hex_32(s, "wallet chaincode"))
                .transpose()?,
        );
        match chaincodes.get(&group) {
            Some(stored) if **stored != *chaincode => {
                return Err(KeepError::InvalidInput(
                    "backup holds shares of one group with different wallet chaincodes".into(),
                ))
            }
            Some(_) => {}
            None => {
                chaincodes.insert(group, chaincode);
            }
        }
    }
    let mut by_group: std::collections::HashMap<[u8; 32], Vec<WalletDescriptor>> =
        std::collections::HashMap::new();
    for d in descriptors {
        crate::frost_bip32::check_version_pair(d)?;
        by_group.entry(d.group_pubkey).or_default().push(d.clone());
    }
    for (group, chaincode) in &chaincodes {
        let versions = by_group.get(group).map_or(&[][..], Vec::as_slice);
        crate::frost_bip32::check_held_share_versions(group, versions, **chaincode)?;
    }
    Ok(())
}

/// Create an encrypted backup of all vault data.
pub fn create_backup(keep: &Keep, passphrase: &str) -> Result<Vec<u8>> {
    if !keep.is_unlocked() {
        return Err(KeepError::Locked);
    }

    let data_key = keep.data_key()?;

    let key_records = keep.list_keys()?;
    let mut backup_keys = Vec::with_capacity(key_records.len());
    for record in &key_records {
        let encrypted = EncryptedData::from_bytes(&record.encrypted_secret)?;
        let decrypted = crypto::decrypt(&encrypted, &data_key)?;
        let secret_bytes = decrypted.as_slice()?;
        backup_keys.push(BackupKey {
            pubkey: hex::encode(record.pubkey),
            key_type: key_type_to_string(&record.key_type),
            name: record.name.clone(),
            created_at: record.created_at,
            last_used: record.last_used,
            sign_count: record.sign_count,
            secret: hex::encode(secret_bytes.as_slice()),
        });
    }

    let stored_shares = keep.frost_list_shares()?;
    let mut backup_shares = Vec::with_capacity(stored_shares.len());
    for share in &stored_shares {
        let decrypted = share.decrypt(&data_key)?;
        backup_shares.push(BackupShare {
            identifier: share.metadata.identifier,
            threshold: share.metadata.threshold,
            total_shares: share.metadata.total_shares,
            group_pubkey: hex::encode(share.metadata.group_pubkey),
            name: share.metadata.name.clone(),
            created_at: share.metadata.created_at,
            last_used: share.metadata.last_used,
            sign_count: share.metadata.sign_count,
            did_backup: share.metadata.did_backup,
            key_package: hex::encode(decrypted.key_package_bytes()),
            pubkey_package: hex::encode(&share.pubkey_package),
            ciphersuite: share.ciphersuite,
            group_subkey_secret: share.metadata.group_subkey_secret.map(hex::encode),
            wallet_chaincode: share.metadata.wallet_chaincode.map(hex::encode),
        });
    }

    let secret_records = keep.list_secrets()?;
    let mut backup_secrets = Vec::with_capacity(secret_records.len());
    for record in &secret_records {
        // For a threshold-sealed secret `record.value` is the DEK-ciphertext (not
        // plaintext); the seal carries the wrapped DEK + OPRF params. Backing both
        // up preserves the quorum gate without ever holding the plaintext.
        let seal = keep.load_secret_seal(&record.id)?.map(|s| BackupSeal {
            wrapped_dek: hex::encode(&s.wrapped_dek),
            oprf_id: s.oprf_id.clone(),
            epoch: s.epoch,
        });
        backup_secrets.push(BackupSecret {
            id: hex::encode(record.id),
            name: record.name.clone(),
            kind: secret_kind_to_string(record.kind),
            value: hex::encode(&record.value),
            created_at: record.created_at,
            updated_at: record.updated_at,
            seal,
        });
    }

    let descriptors = keep.list_all_wallet_descriptor_versions()?;
    let relay_configs = keep.list_relay_configs()?;
    let health_statuses = keep.list_health_statuses()?;
    let kill_switch = keep.get_kill_switch()?;
    let proxy = keep.get_proxy_config()?;
    let audit_entries = keep.read_audit_entries()?;

    let backup = VaultBackup {
        version: backup_version(&backup_shares),
        created_at: chrono::Utc::now().to_rfc3339(),
        keys: backup_keys,
        shares: backup_shares,
        wallet_descriptors: descriptors,
        relay_configs,
        health_statuses,
        config: BackupConfig {
            kill_switch,
            proxy: if proxy.enabled { Some(proxy) } else { None },
        },
        audit_entries,
        secrets: backup_secrets,
    };
    check_key_secrets(&backup.keys)?;
    check_share_chaincodes(&backup.shares, &backup.wallet_descriptors)?;
    encode_backup(&backup, passphrase)
}

struct ParsedHeader {
    version: u16,
    salt: [u8; SALT_SIZE],
    params: Argon2Params,
    nonce: [u8; NONCE_SIZE],
}

fn parse_header(data: &[u8]) -> Result<ParsedHeader> {
    if data.len() < HEADER_SIZE {
        return Err(KeepError::InvalidInput("backup file too small".into()));
    }
    if data.len() > MAX_BACKUP_SIZE {
        return Err(KeepError::InvalidInput(format!(
            "backup file too large ({} bytes, max {MAX_BACKUP_SIZE})",
            data.len()
        )));
    }

    if &data[0..8] != MAGIC {
        return Err(KeepError::InvalidInput("invalid backup file magic".into()));
    }

    let version = u16::from_le_bytes([data[8], data[9]]);
    if version != VERSION && version != VERSION_CHAINCODE {
        return Err(KeepError::InvalidInput(format!(
            "unsupported backup version: {version}"
        )));
    }

    let flags = u16::from_le_bytes([data[10], data[11]]);
    if flags != 0 {
        return Err(KeepError::InvalidInput(format!(
            "unsupported backup flags: {flags}"
        )));
    }

    let mut salt = [0u8; SALT_SIZE];
    salt.copy_from_slice(&data[12..44]);

    let le32 = |offset: usize| -> Result<u32> {
        let slice = data
            .get(offset..offset + 4)
            .ok_or_else(|| KeepError::InvalidInput("backup header truncated".into()))?;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    };
    let memory_kib = le32(44)?;
    let iterations = le32(48)?;
    let parallelism = le32(52)?;

    const MIN_MEMORY_KIB: u32 = 65_536; // 64 MiB
    const MAX_MEMORY_KIB: u32 = 256 * 1024; // 256 MiB
    const MIN_ITERATIONS: u32 = 2;
    const MAX_ITERATIONS: u32 = 64;
    const MAX_PARALLELISM: u32 = 16;
    if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory_kib) {
        return Err(KeepError::InvalidInput(format!(
            "backup argon2 memory out of range: {memory_kib} KiB (min {MIN_MEMORY_KIB}, max {MAX_MEMORY_KIB})"
        )));
    }
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(KeepError::InvalidInput(format!(
            "backup argon2 iterations out of range: {iterations} (min {MIN_ITERATIONS}, max {MAX_ITERATIONS})"
        )));
    }
    if parallelism == 0 || parallelism > MAX_PARALLELISM {
        return Err(KeepError::InvalidInput(format!(
            "backup argon2 parallelism out of range: {parallelism}"
        )));
    }

    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&data[56..80]);

    Ok(ParsedHeader {
        version,
        salt,
        params: Argon2Params {
            memory_kib,
            iterations,
            parallelism,
        },
        nonce,
    })
}

/// Decrypt a backup file and return its contents.
pub fn decrypt_backup(data: &[u8], passphrase: &str) -> Result<DecryptedBackup> {
    let header = parse_header(data)?;
    let key = crypto::derive_key(passphrase.as_bytes(), &header.salt, header.params)?;

    let encrypted = EncryptedData {
        nonce: header.nonce,
        ciphertext: data[HEADER_SIZE..].to_vec(),
    };

    let decrypted = if header.version == VERSION {
        crypto::decrypt(&encrypted, &key)?
    } else {
        crypto::decrypt_with_aad(&encrypted, &header_aad(data), &key)?
    };
    let json_bytes = decrypted.as_slice()?;

    let vault: VaultBackup = serde_json::from_slice(json_bytes.as_ref())
        .map_err(|e| KeepError::Other(format!("backup deserialization failed: {e}")))?;
    if vault.version != header.version {
        return Err(KeepError::InvalidInput(format!(
            "backup version {} does not match its header version {}",
            vault.version, header.version
        )));
    }
    check_key_secrets(&vault.keys)?;
    check_share_chaincodes(&vault.shares, &vault.wallet_descriptors)?;

    Ok(DecryptedBackup {
        keys: vault.keys,
        shares: vault.shares,
        wallet_descriptors: vault.wallet_descriptors,
        relay_configs: vault.relay_configs,
        health_statuses: vault.health_statuses,
        config: vault.config,
        audit_entries: vault.audit_entries,
        secrets: vault.secrets,
        created_at: vault.created_at,
    })
}

/// Verify a backup file and return summary information.
pub fn verify_backup(data: &[u8], passphrase: &str) -> Result<BackupInfo> {
    let file_size = data.len();
    let decrypted = decrypt_backup(data, passphrase)?;
    Ok(BackupInfo {
        key_count: decrypted.keys.len(),
        share_count: decrypted.shares.len(),
        descriptor_count: decrypted.wallet_descriptors.len(),
        created_at: decrypted.created_at.clone(),
        file_size,
    })
}

fn restore_to_path(backup: &DecryptedBackup, path: &Path, vault_password: &str) -> Result<()> {
    let mut keep = Keep::create(path, vault_password)?;
    let data_key = keep.data_key()?;

    for bk in &backup.keys {
        let secret = decode_hex_32(&bk.secret, "secret")?;
        let encrypted = crypto::encrypt(&secret, &data_key)?;
        let pubkey = decode_hex_32(&bk.pubkey, "pubkey")?;

        let record = KeyRecord {
            id: crypto::blake2b_256(&pubkey),
            pubkey,
            key_type: string_to_key_type(&bk.key_type)?,
            name: bk.name.clone(),
            created_at: bk.created_at,
            last_used: bk.last_used,
            sign_count: bk.sign_count,
            encrypted_secret: encrypted.to_bytes(),
        };
        keep.restore_key_record(&record)?;
    }

    for bs in &backup.shares {
        let key_package_bytes = hex::decode(&bs.key_package)
            .map_err(|e| KeepError::Other(format!("hex decode key_package: {e}")))?;

        let pubkey_package = hex::decode(&bs.pubkey_package)
            .map_err(|e| KeepError::Other(format!("hex decode pubkey_package: {e}")))?;

        let group_pubkey = decode_hex_32(&bs.group_pubkey, "group pubkey")?;

        let metadata = crate::frost::ShareMetadata {
            identifier: bs.identifier,
            threshold: bs.threshold,
            total_shares: bs.total_shares,
            group_pubkey,
            name: bs.name.clone(),
            created_at: bs.created_at,
            last_used: bs.last_used,
            sign_count: bs.sign_count,
            did_backup: bs.did_backup,
            group_subkey_secret: bs
                .group_subkey_secret
                .as_deref()
                .map(|s| decode_hex_32(s, "group subkey secret"))
                .transpose()?,
            wallet_chaincode: bs
                .wallet_chaincode
                .as_deref()
                .map(|s| decode_hex_32(s, "wallet chaincode"))
                .transpose()?,
        };
        let package =
            crate::frost::SharePackage::from_bytes(metadata, key_package_bytes, pubkey_package);
        let share = StoredShare::encrypt_with_ciphersuite(&package, bs.ciphersuite, &data_key)?;
        keep.restore_stored_share(&share)?;
    }

    // Stored as backed up, without the change-chain check a new version
    // gets, so a version stored before that check still restores.
    for d in &backup.wallet_descriptors {
        keep.storage.store_descriptor(d)?;
    }

    for c in &backup.relay_configs {
        keep.store_relay_config(c)?;
    }

    for h in &backup.health_statuses {
        keep.store_health_status(h)?;
    }

    for bs in &backup.secrets {
        let id: [u8; 32] = decode_hex_32(&bs.id, "secret id")?;
        let value = Zeroizing::new(
            hex::decode(&bs.value)
                .map_err(|e| KeepError::Other(format!("hex decode secret value: {e}")))?,
        );
        // Preserve the original id/timestamps so a restored secret keeps its
        // identity; only `SecretRecord::new` mints a fresh id, which we bypass.
        let record = SecretRecord {
            id,
            name: bs.name.clone(),
            kind: string_to_secret_kind(&bs.kind)?,
            value: value.to_vec(),
            created_at: bs.created_at,
            updated_at: bs.updated_at,
        };
        match &bs.seal {
            // Threshold-sealed: `value` is the DEK-ciphertext; restore it with the
            // seal so the value stays gated behind the OPRF quorum.
            Some(bseal) => {
                let seal = crate::secret::ThresholdSeal {
                    wrapped_dek: hex::decode(&bseal.wrapped_dek)
                        .map_err(|e| KeepError::Other(format!("hex decode wrapped dek: {e}")))?,
                    oprf_id: bseal.oprf_id.clone(),
                    epoch: bseal.epoch,
                };
                keep.restore_sealed_secret(&record, &seal)?;
            }
            None => keep.restore_secret(&record)?,
        }
    }

    keep.set_kill_switch(backup.config.kill_switch)?;
    if let Some(proxy) = &backup.config.proxy {
        keep.set_proxy_config(proxy)?;
    }

    if !backup.audit_entries.is_empty() {
        let data_key = keep.data_key()?;
        let mut audit = AuditLog::open(path, &data_key)?;
        audit.restore_entries(&backup.audit_entries, &data_key)?;
        // The restored entries carry the source vault's notes that a record
        // was kept; this vault's record starts here, so the first unlock does
        // not take the new vault for one whose record was deleted.
        keep.record_audit_place(audit.seq(), audit.last_hash())?;
    }

    drop(keep);
    Ok(())
}

/// Restore a backup to a new vault at the target path.
pub fn restore_backup(
    data: &[u8],
    passphrase: &str,
    target: &Path,
    vault_password: &str,
) -> Result<BackupInfo> {
    let backup = decrypt_backup(data, passphrase)?;

    let info = BackupInfo {
        key_count: backup.keys.len(),
        share_count: backup.shares.len(),
        descriptor_count: backup.wallet_descriptors.len(),
        created_at: backup.created_at.clone(),
        file_size: data.len(),
    };

    if target.exists() {
        return Err(KeepError::AlreadyExists(target.display().to_string()));
    }

    let rand_suffix: [u8; 8] = entropy::try_random_bytes()?;
    let temp_name = format!(
        "{}.restore-{}",
        target
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault".into()),
        hex::encode(rand_suffix)
    );
    let temp_target = target.with_file_name(temp_name);

    if let Err(e) = restore_to_path(&backup, &temp_target, vault_password) {
        let _ = std::fs::remove_dir_all(&temp_target);
        return Err(e);
    }

    std::fs::rename(&temp_target, target).map_err(|e| {
        let _ = std::fs::remove_dir_all(&temp_target);
        KeepError::Other(format!("failed to finalize restore: {e}"))
    })?;

    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Argon2Params;
    use tempfile::tempdir;

    fn create_test_keep(path: &Path) -> Keep {
        Keep::create_with_params(path, "test-password-123", Argon2Params::TESTING)
            .expect("create keep")
    }

    #[test]
    fn test_backup_roundtrip() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("source");
        let mut keep = create_test_keep(&vault_path);
        keep.generate_key("test-key").expect("generate key");

        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        assert!(backup_data.len() > HEADER_SIZE);

        let info = verify_backup(&backup_data, "backup-passphrase-ok").unwrap();
        assert_eq!(info.key_count, 1);
        assert_eq!(info.share_count, 0);
        assert_eq!(info.descriptor_count, 0);

        let restore_path = dir.path().join("restored");
        let info = restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &restore_path,
            "new-password-123",
        )
        .unwrap();
        assert_eq!(info.key_count, 1);

        let mut restored = Keep::open(&restore_path).unwrap();
        restored.unlock("new-password-123").unwrap();
        let keys = restored.list_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "test-key");
    }

    fn decrypted_body(data: &[u8], passphrase: &str) -> (Vec<u8>, crypto::SecretKey) {
        let header = parse_header(data).unwrap();
        let key = crypto::derive_key(passphrase.as_bytes(), &header.salt, header.params).unwrap();
        let encrypted = EncryptedData {
            nonce: header.nonce,
            ciphertext: data[HEADER_SIZE..].to_vec(),
        };
        let plain = if header.version == VERSION {
            crypto::decrypt(&encrypted, &key).unwrap()
        } else {
            crypto::decrypt_with_aad(&encrypted, &header_aad(data), &key).unwrap()
        };
        (plain.as_slice().unwrap().to_vec(), key)
    }

    fn decrypted_json(data: &[u8], passphrase: &str) -> serde_json::Value {
        serde_json::from_slice(&decrypted_body(data, passphrase).0).unwrap()
    }

    fn chaincode_share(group: u8, identifier: u16, chaincode: Option<[u8; 32]>) -> BackupShare {
        BackupShare {
            identifier,
            threshold: 2,
            total_shares: 3,
            group_pubkey: hex::encode([group; 32]),
            name: "share".into(),
            created_at: 1_700_000_000,
            last_used: None,
            sign_count: 0,
            did_backup: false,
            key_package: hex::encode([1u8; 48]),
            pubkey_package: hex::encode([2u8; 48]),
            ciphersuite: Default::default(),
            group_subkey_secret: None,
            wallet_chaincode: chaincode.map(hex::encode),
        }
    }

    fn backup_of(shares: Vec<BackupShare>) -> Vec<u8> {
        sealed_unchecked(shares, vec![])
    }

    /// A backup of `shares` and `wallet_descriptors` sealed without the
    /// creation-time wallet chain check, as an older or foreign writer could.
    fn sealed_unchecked(
        shares: Vec<BackupShare>,
        wallet_descriptors: Vec<WalletDescriptor>,
    ) -> Vec<u8> {
        let backup = VaultBackup {
            version: backup_version(&shares),
            created_at: chrono::Utc::now().to_rfc3339(),
            keys: vec![],
            shares,
            wallet_descriptors,
            relay_configs: vec![],
            health_statuses: vec![],
            config: BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            audit_entries: vec![],
            secrets: vec![],
        };
        encode_backup(&backup, "backup-passphrase-ok").unwrap()
    }

    fn create_of(
        shares: Vec<BackupShare>,
        wallet_descriptors: Vec<WalletDescriptor>,
    ) -> Result<Vec<u8>> {
        create_backup_from_data(
            vec![],
            shares,
            wallet_descriptors,
            vec![],
            vec![],
            BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "backup-passphrase-ok",
        )
    }

    #[test]
    fn a_group_whose_versions_span_chains_backs_up_and_restores() {
        let dir = tempdir().unwrap();
        let mut keep = create_test_keep(&dir.path().join("source"));
        let shares = keep
            .frost_generate(2, 3, "g", crate::frost::WalletChaincode::Random)
            .unwrap();
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let legacy = crate::frost_bip32::legacy_chaincode(&group);
        let xpub = |chaincode: [u8; 32]| bitcoin::bip32::Xpub {
            network: bitcoin::NetworkKind::Test,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
            public_key: bitcoin::secp256k1::PublicKey::from_slice(
                &[&[0x02u8][..], &group[..]].concat(),
            )
            .unwrap(),
            chain_code: chaincode.into(),
        };
        let version = |receive: [u8; 32], change: [u8; 32], version: u32| WalletDescriptor {
            group_pubkey: group,
            external_descriptor: format!("tr({}/0/*)", xpub(receive)),
            internal_descriptor: format!("tr({}/1/*)", xpub(change)),
            network: "regtest".into(),
            created_at: 0,
            device_registrations: Vec::new(),
            policy_hash: [0; 32],
            version,
            previous_descriptor_hash: None,
            policy: None,
        };
        keep.store_wallet_descriptor(&version(legacy, legacy, 1))
            .unwrap();
        keep.store_wallet_descriptor(&version(own, own, 2)).unwrap();
        let Err(e) = keep.store_wallet_descriptor(&version(own, legacy, 3)) else {
            panic!("a version whose change is on another chain must be refused")
        };
        assert!(e.to_string().contains("change descriptor"), "{e}");

        let data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        let target = dir.path().join("restored");
        let info =
            restore_backup(&data, "backup-passphrase-ok", &target, "new-password-456").unwrap();
        assert_eq!((info.share_count, info.descriptor_count), (3, 2));
        let mut restored = Keep::open(&target).unwrap();
        restored.unlock("new-password-456").unwrap();
        assert_eq!(
            restored
                .list_wallet_descriptor_versions(&group)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(restored.frost_wallet_chaincode(&group).unwrap(), Some(own));

        let share = |chaincode: Option<[u8; 32]>| {
            let mut share = chaincode_share(0, 1, chaincode);
            share.group_pubkey = hex::encode(group);
            share
        };
        for (chaincode, versions, why) in [
            (
                None,
                vec![
                    version(legacy, legacy, 1),
                    version([0x42; 32], [0x42; 32], 2),
                ],
                "different wallet chain",
            ),
            (
                Some(own),
                vec![version(legacy, legacy, 1), version(own, legacy, 2)],
                "change descriptor",
            ),
        ] {
            let Err(e) = create_of(vec![share(chaincode)], versions.clone()) else {
                panic!("a backup with a version off its group's chains must not be created")
            };
            assert!(e.to_string().contains(why), "{e}");
            let Err(e) = decrypt_backup(
                &sealed_unchecked(vec![share(chaincode)], versions),
                "backup-passphrase-ok",
            ) else {
                panic!("a backup with a version off its group's chains must be refused")
            };
            assert!(e.to_string().contains(why), "{e}");
        }
        let target = dir.path().join("refused");
        assert!(restore_backup(
            &sealed_unchecked(vec![share(None)], vec![version([0x42; 32], [0x42; 32], 1)]),
            "backup-passphrase-ok",
            &target,
            "new-password-456",
        )
        .is_err());
        assert!(!target.exists());
        decrypt_backup(
            &sealed_unchecked(
                vec![share(Some(own))],
                vec![version(legacy, legacy, 1), version(own, own, 2)],
            ),
            "backup-passphrase-ok",
        )
        .unwrap();
    }

    #[test]
    fn a_watch_only_version_whose_halves_disagree_is_refused() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[0x12; 32]).unwrap();
        let (xonly, _) = secret.x_only_public_key(&secp);
        let group = xonly.serialize();
        let half = |chaincode: [u8; 32], branch: u32| {
            let xpub = bitcoin::bip32::Xpub {
                network: bitcoin::NetworkKind::Test,
                depth: 0,
                parent_fingerprint: Default::default(),
                child_number: bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
                public_key: xonly.public_key(bitcoin::secp256k1::Parity::Even),
                chain_code: chaincode.into(),
            };
            format!("tr({xpub}/{branch}/*)")
        };
        let version = |internal: String| WalletDescriptor {
            group_pubkey: group,
            external_descriptor: half([7; 32], 0),
            internal_descriptor: internal,
            network: "regtest".into(),
            created_at: 0,
            device_registrations: Vec::new(),
            policy_hash: [0; 32],
            version: 1,
            previous_descriptor_hash: None,
            policy: None,
        };
        let bad = version(half([8; 32], 1));
        let e = create_of(vec![], vec![bad.clone()]).unwrap_err();
        assert!(
            e.to_string().contains(&format!(
                "version 1 of the wallet descriptor of group {}",
                hex::encode(group)
            )),
            "{e}"
        );
        let Err(e) = decrypt_backup(&sealed_unchecked(vec![], vec![bad]), "backup-passphrase-ok")
        else {
            panic!("a watch-only version whose halves disagree must not decrypt")
        };
        assert!(e.to_string().contains("change descriptor"), "{e}");

        for internal in [half([7; 32], 1), String::new()] {
            let data = create_of(vec![], vec![version(internal)]).unwrap();
            assert!(decrypt_backup(&data, "backup-passphrase-ok").is_ok());
        }
    }

    #[test]
    fn a_key_whose_secret_is_not_32_bytes_of_hex_is_refused() {
        for secret in ["zz".repeat(32), "11".repeat(31)] {
            let backup = VaultBackup {
                version: VERSION,
                created_at: chrono::Utc::now().to_rfc3339(),
                keys: vec![BackupKey {
                    pubkey: hex::encode([2u8; 32]),
                    key_type: "Nostr".into(),
                    name: "key".into(),
                    created_at: 0,
                    last_used: None,
                    sign_count: 0,
                    secret: secret.clone(),
                }],
                shares: vec![],
                wallet_descriptors: vec![],
                relay_configs: vec![],
                health_statuses: vec![],
                config: BackupConfig {
                    kill_switch: false,
                    proxy: None,
                },
                audit_entries: vec![],
                secrets: vec![],
            };
            let data = encode_backup(&backup, "backup-passphrase-ok").unwrap();
            assert!(
                verify_backup(&data, "backup-passphrase-ok").is_err(),
                "{secret}"
            );
        }
    }

    #[test]
    fn a_key_beside_a_watch_only_version_on_another_chain_backs_up() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[0x11; 32]).unwrap();
        let (xonly, _) = secret.x_only_public_key(&secp);
        let group = xonly.serialize();
        let legacy = crate::frost_bip32::legacy_chaincode(&group);
        let version = |chaincode: [u8; 32]| {
            let xpub = bitcoin::bip32::Xpub {
                network: bitcoin::NetworkKind::Test,
                depth: 0,
                parent_fingerprint: Default::default(),
                child_number: bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
                public_key: xonly.public_key(bitcoin::secp256k1::Parity::Even),
                chain_code: chaincode.into(),
            };
            WalletDescriptor {
                group_pubkey: group,
                external_descriptor: format!("tr({xpub}/0/*)"),
                internal_descriptor: format!("tr({xpub}/1/*)"),
                network: "regtest".into(),
                created_at: 0,
                device_registrations: Vec::new(),
                policy_hash: [0; 32],
                version: 1,
                previous_descriptor_hash: None,
                policy: None,
            }
        };
        let sealed_with = |descriptor: WalletDescriptor, shares: Vec<BackupShare>| {
            let backup = VaultBackup {
                version: backup_version(&shares),
                created_at: chrono::Utc::now().to_rfc3339(),
                keys: vec![BackupKey {
                    pubkey: hex::encode(group),
                    key_type: "Nostr".into(),
                    name: "key".into(),
                    created_at: 0,
                    last_used: None,
                    sign_count: 0,
                    secret: hex::encode([0x11u8; 32]),
                }],
                shares,
                wallet_descriptors: vec![descriptor],
                relay_configs: vec![],
                health_statuses: vec![],
                config: BackupConfig {
                    kill_switch: false,
                    proxy: None,
                },
                audit_entries: vec![],
                secrets: vec![],
            };
            encode_backup(&backup, "backup-passphrase-ok").unwrap()
        };
        let sealed = |descriptor: WalletDescriptor| sealed_with(descriptor, vec![]);
        for chaincode in [[0x42; 32], legacy] {
            assert!(
                decrypt_backup(&sealed(version(chaincode)), "backup-passphrase-ok").is_ok(),
                "a vault key puts no chain on its group"
            );
        }

        let dir = tempdir().unwrap();
        let mut keep = create_test_keep(&dir.path().join("source"));
        let key_group = keep.generate_key("key").unwrap();
        let keep_version = |chaincode: [u8; 32]| {
            let xpub = bitcoin::bip32::Xpub {
                network: bitcoin::NetworkKind::Test,
                depth: 0,
                parent_fingerprint: Default::default(),
                child_number: bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
                public_key: bitcoin::secp256k1::PublicKey::from_slice(
                    &[&[0x02u8][..], &key_group[..]].concat(),
                )
                .unwrap(),
                chain_code: chaincode.into(),
            };
            WalletDescriptor {
                group_pubkey: key_group,
                external_descriptor: format!("tr({xpub}/0/*)"),
                internal_descriptor: format!("tr({xpub}/1/*)"),
                ..version(chaincode)
            }
        };
        keep.store_wallet_descriptor(&keep_version([0x42; 32]))
            .unwrap();
        let data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        let restored = restore_backup(
            &data,
            "backup-passphrase-ok",
            &dir.path().join("restored"),
            "vault-password-ok",
        );
        assert!(restored.is_ok(), "{restored:?}");

        let mut ed25519 = chaincode_share(0, 1, Some([0x42; 32]));
        ed25519.group_pubkey = hex::encode(group);
        ed25519.ciphersuite = crate::frost::Ciphersuite::Ed25519;
        let mut secp = chaincode_share(0, 2, Some([0x43; 32]));
        secp.group_pubkey = hex::encode(group);
        assert!(
            decrypt_backup(
                &sealed_with(version([0x43; 32]), vec![ed25519, secp]),
                "backup-passphrase-ok",
            )
            .is_ok(),
            "an Ed25519 share says nothing of the group's wallet chain"
        );
    }

    #[test]
    fn relabeling_a_version_2_backup_as_version_1_fails_to_decrypt() {
        let data = backup_of(vec![chaincode_share(7, 1, Some([0x42u8; 32]))]);
        assert_eq!(u16::from_le_bytes([data[8], data[9]]), VERSION_CHAINCODE);
        assert!(decrypt_backup(&data, "backup-passphrase-ok").is_ok());

        let mut relabeled = data.clone();
        relabeled[8..10].copy_from_slice(&VERSION.to_le_bytes());
        let Err(err) = decrypt_backup(&relabeled, "backup-passphrase-ok") else {
            panic!("a relabeled backup must not decrypt")
        };
        let Err(wrong) = decrypt_backup(&data, "wrong-passphrase") else {
            panic!("a wrong passphrase must fail")
        };
        assert_eq!(err.to_string(), wrong.to_string());

        let mut padded = data.clone();
        padded[HEADER_SIZE - 1] = 1;
        assert!(decrypt_backup(&padded, "backup-passphrase-ok").is_err());
    }

    #[test]
    fn a_body_version_that_disagrees_with_the_header_is_refused() {
        let data = backup_of(vec![chaincode_share(7, 1, Some([0x42u8; 32]))]);
        let (body, key) = decrypted_body(&data, "backup-passphrase-ok");
        let encrypted = crypto::encrypt(&body, &key).unwrap();
        let mut reframed = data[..HEADER_SIZE].to_vec();
        reframed[8..10].copy_from_slice(&VERSION.to_le_bytes());
        reframed[HEADER_NONCE_OFFSET..HEADER_NONCE_OFFSET + NONCE_SIZE]
            .copy_from_slice(&encrypted.nonce);
        reframed.extend_from_slice(&encrypted.ciphertext);
        let Err(err) = decrypt_backup(&reframed, "backup-passphrase-ok") else {
            panic!("a version mismatch must be refused")
        };
        assert!(
            err.to_string().contains("does not match its header"),
            "{err}"
        );
    }

    #[test]
    fn a_backup_with_one_group_on_two_chaincodes_is_refused() {
        for second in [Some([0xA5u8; 32]), None] {
            let data = backup_of(vec![
                chaincode_share(7, 1, Some([0x42u8; 32])),
                chaincode_share(7, 2, second),
                chaincode_share(8, 1, None),
            ]);
            let Err(err) = create_of(
                vec![
                    chaincode_share(7, 1, Some([0x42u8; 32])),
                    chaincode_share(7, 2, second),
                ],
                vec![],
            ) else {
                panic!("a backup of a group on two chaincodes must not be created")
            };
            assert!(
                err.to_string().contains("different wallet chaincodes"),
                "{err}"
            );
            let Err(err) = decrypt_backup(&data, "backup-passphrase-ok") else {
                panic!("a group on two chaincodes must be refused")
            };
            assert!(
                err.to_string().contains("different wallet chaincodes"),
                "{err}"
            );
            let dir = tempdir().unwrap();
            let target = dir.path().join("dst");
            assert!(
                restore_backup(&data, "backup-passphrase-ok", &target, "new-password-456").is_err()
            );
            assert!(!target.exists());
        }

        let data = backup_of(vec![
            chaincode_share(7, 1, Some([0x42u8; 32])),
            chaincode_share(7, 2, Some([0x42u8; 32])),
            chaincode_share(8, 1, None),
        ]);
        assert_eq!(
            decrypt_backup(&data, "backup-passphrase-ok")
                .unwrap()
                .shares
                .len(),
            3
        );
    }

    #[test]
    fn backup_without_a_wallet_chaincode_stays_version_1() {
        let dir = tempdir().unwrap();
        let mut keep = create_test_keep(&dir.path().join("src"));
        keep.unlock("test-password-123").unwrap();
        keep.frost_generate(2, 3, "legacy", crate::frost::WalletChaincode::Legacy)
            .unwrap();

        let data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        assert_eq!(u16::from_le_bytes([data[8], data[9]]), VERSION);
        let json = decrypted_json(&data, "backup-passphrase-ok");
        assert_eq!(json["version"], 1);
        for share in json["shares"].as_array().unwrap() {
            assert!(share.get("wallet_chaincode").is_none(), "{share}");
        }

        let dst = dir.path().join("dst");
        restore_backup(&data, "backup-passphrase-ok", &dst, "new-password-456").unwrap();
        let mut restored = Keep::open(&dst).unwrap();
        restored.unlock("new-password-456").unwrap();
        let shares = restored.frost_list_shares().unwrap();
        assert_eq!(shares.len(), 3);
        assert!(shares.iter().all(|s| s.metadata.wallet_chaincode.is_none()));
    }

    #[test]
    fn backup_with_a_wallet_chaincode_is_version_2_and_restores_it() {
        let dir = tempdir().unwrap();
        let mut keep = create_test_keep(&dir.path().join("src"));
        keep.unlock("test-password-123").unwrap();
        keep.frost_generate(2, 3, "chaincode", crate::frost::WalletChaincode::Random)
            .unwrap();
        for mut stored in keep.frost_list_shares().unwrap() {
            stored.metadata.wallet_chaincode = Some([0x42u8; 32]);
            keep.restore_stored_share(&stored).unwrap();
        }

        let data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        assert_eq!(u16::from_le_bytes([data[8], data[9]]), VERSION_CHAINCODE);
        let json = decrypted_json(&data, "backup-passphrase-ok");
        assert_eq!(json["version"], 2);

        let dst = dir.path().join("dst");
        restore_backup(&data, "backup-passphrase-ok", &dst, "new-password-456").unwrap();
        let mut restored = Keep::open(&dst).unwrap();
        restored.unlock("new-password-456").unwrap();
        let shares = restored.frost_list_shares().unwrap();
        assert_eq!(shares.len(), 3);
        for share in shares {
            assert_eq!(share.metadata.wallet_chaincode, Some([0x42u8; 32]));
        }

        let mut future = data.clone();
        future[8..10].copy_from_slice(&3u16.to_le_bytes());
        let err = verify_backup(&future, "backup-passphrase-ok").unwrap_err();
        assert!(
            err.to_string().contains("unsupported backup version"),
            "{err}"
        );
    }

    #[test]
    fn test_wrong_passphrase() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("source");
        let keep = create_test_keep(&vault_path);

        let backup_data = create_backup(&keep, "correct-passphrase").unwrap();
        let result = verify_backup(&backup_data, "wrong-passphrase");
        assert!(result.is_err());
    }

    #[test]
    fn test_short_passphrase_rejected() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("source");
        let keep = create_test_keep(&vault_path);
        let result = create_backup(&keep, "short");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("at least"));
    }

    #[test]
    fn test_invalid_magic() {
        let mut data = vec![0u8; HEADER_SIZE + 100];
        data[0..8].copy_from_slice(b"BADMAGIC");
        let result = verify_backup(&data, "any-pass");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("magic"));
    }

    /// A restored vault still reports a failed migration its source log
    /// recorded, so a backup and restore cannot launder it.
    #[test]
    fn restore_keeps_a_failed_migration_reported() {
        use crate::audit::test_support::{format1_line, write_format1_log};
        use crate::audit::{AuditEntry, AuditEventType};

        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let data_key = {
            let mut keep = create_test_keep(&src_path);
            keep.unlock("test-password-123").unwrap();
            keep.data_key().unwrap()
        };
        let entries: Vec<AuditEntry> = (0..3)
            .map(|_| AuditEntry::new(AuditEventType::VaultUnlock, [0; 32]))
            .collect();
        write_format1_log(&src_path, &data_key, entries);
        let log = src_path.join("audit.log");
        let mut text = std::fs::read_to_string(&log).unwrap();
        let mut broken = AuditEntry::new(AuditEventType::VaultLock, [9; 32]);
        broken.format = 1;
        let broken = broken.finalize();
        text.push_str(&format1_line(&broken, &data_key));
        std::fs::write(&log, text).unwrap();

        let mut keep = Keep::open(&src_path).unwrap();
        keep.unlock("test-password-123").unwrap();
        let failed = keep.audit_verify().unwrap().migration.unwrap();
        assert!(!failed.old_chain_valid);
        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();

        let dst_path = dir.path().join("dst");
        restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();
        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();
        let report = restored.audit_verify().unwrap();
        assert!(report.valid);
        assert_eq!(report.migration.map(|m| m.old_chain_valid), Some(false));
        assert_eq!(report.migration.map(|m| m.old_head), Some(failed.old_head));
        assert!(report.holds_untrusted_entries());

        // Once the source's untrusted entries are pruned, the restored copy
        // no longer claims to hold any, though it still reports the failure.
        keep.audit_set_retention(crate::audit::RetentionPolicy {
            max_entries: Some(1),
            max_age_days: None,
        });
        keep.audit_apply_retention().unwrap();
        let source = keep.audit_verify().unwrap();
        assert!(!source.holds_untrusted_entries());
        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        let dst_path = dir.path().join("dst2");
        restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();
        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();
        let report = restored.audit_verify().unwrap();
        assert!(report.valid);
        assert_eq!(report.migration.map(|m| m.old_chain_valid), Some(false));
        assert!(!report.holds_untrusted_entries());
    }

    #[test]
    fn test_audit_log_preserved_across_backup_restore() {
        // Backup must ship decrypted audit entries; restore must re-encrypt
        // them under the new vault's data key and emit a hash chain that
        // verifies cleanly. Without this, `audit list` / `audit verify` on a
        // restored vault sees zero history (the silent regression from #447).
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let mut keep = create_test_keep(&src_path);
        // `Keep::create_with_params` returns unlocked but with audit = None.
        // Call unlock so subsequent operations write audit entries (matches
        // the CLI flow which does Keep::open + unlock).
        keep.unlock("test-password-123").unwrap();
        keep.generate_key("k1").unwrap();
        keep.generate_key("k2").unwrap();

        let source_entries = keep.read_audit_entries().unwrap();
        let source_count = source_entries.len();
        assert!(source_count >= 2, "source audit must have entries");

        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();

        let dst_path = dir.path().join("dst");
        restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();

        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();
        // The source's notes that a record was kept do not make the new
        // vault's first unlock report a deleted record.
        assert!(
            restored.audit_warnings().is_empty(),
            "{:?}",
            restored.audit_warnings()
        );
        let restored_entries = restored.read_audit_entries().unwrap();

        // Restored vault must contain at least every source entry, in source
        // order, before any post-restore entries the unlock above appended.
        assert!(
            restored_entries.len() >= source_count,
            "restored audit must include all source entries (have {}, want >= {})",
            restored_entries.len(),
            source_count
        );
        for (i, src) in source_entries.iter().enumerate() {
            let dst = &restored_entries[i];
            assert_eq!(dst.event_type, src.event_type, "entry {i} event_type");
            assert_eq!(dst.pubkey, src.pubkey, "entry {i} pubkey");
            assert_eq!(dst.timestamp, src.timestamp, "entry {i} timestamp");
        }
    }

    #[test]
    fn backup_roundtrip_preserves_secrets() {
        use crate::secret::{SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let mut keep = create_test_keep(&src_path);
        keep.unlock("test-password-123").unwrap();

        let rec = SecretRecord::new(
            "db password".into(),
            SecretKind::Password,
            b"s3cr3t".to_vec(),
        )
        .unwrap();
        let id = rec.id;
        let created = rec.created_at;
        keep.store_secret(&rec).unwrap();

        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();

        let dst_path = dir.path().join("dst");
        restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();

        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();
        let loaded = restored
            .load_secret(&id)
            .expect("secret MUST survive backup + restore");
        assert_eq!(loaded.name, "db password");
        assert_eq!(loaded.kind, SecretKind::Password);
        assert_eq!(loaded.value, b"s3cr3t");
        // Restore preserves the original id and timestamps, not fresh ones.
        assert_eq!(loaded.created_at, created);
    }

    /// Agent credentials are bound to this machine's users and a restore must
    /// not revive a revoked one, so a backup carries none of them, nor their
    /// ledgers.
    #[test]
    fn backup_leaves_out_agent_credentials() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let mut keep = create_test_keep(&src_path);
        keep.unlock("test-password-123").unwrap();
        let (credential, _) = keep
            .issue_agent_credential("claude", 1000, b"grant".to_vec(), 1_800_000_000, 3600)
            .unwrap();
        keep.update_agent_ledgers(&[&credential.id], |_| Ok(vec![b"ledger".to_vec()]))
            .unwrap();

        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();
        let dst_path = dir.path().join("dst");
        restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();

        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();
        assert!(restored.agent_credentials().unwrap().is_empty());
        assert!(restored
            .load_agent_ledger(&credential.id)
            .unwrap()
            .is_none());
    }

    /// A threshold-sealed secret MUST survive backup + restore with its value
    /// still gated behind the OPRF quorum: the backup carries the DEK-ciphertext
    /// and the wrapped DEK (never plaintext), so after restore the value only
    /// unseals under the SAME OPRF key -- exactly as before the backup.
    #[test]
    fn backup_roundtrip_preserves_sealed_secrets() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let mut keep = create_test_keep(&src_path);
        keep.unlock("test-password-123").unwrap();

        let oprf_key = crypto::SecretKey::generate().unwrap();
        let to_seal = crate::secret::SecretRecord::new(
            "quorum note".into(),
            crate::secret::SecretKind::Note,
            b"only-with-a-quorum".to_vec(),
        )
        .unwrap();
        let record = keep.store_sealed_secret(to_seal, &oprf_key, 0).unwrap();
        let id = record.id;

        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();

        // The plaintext must NOT appear anywhere in the encrypted-then-decoded
        // backup path; but more strongly, the value in the backup is DEK-ciphertext.
        let dst_path = dir.path().join("dst");
        restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();

        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();

        // Metadata survives and is readable without a quorum.
        let loaded = restored.load_secret(&id).expect("sealed record survives");
        assert_eq!(loaded.name, "quorum note");
        assert_eq!(loaded.kind, crate::secret::SecretKind::Note);
        assert_ne!(
            loaded.value, b"only-with-a-quorum",
            "value must stay sealed"
        );

        // The value only comes back with the OPRF key; a wrong key stays sealed.
        let revealed = restored
            .reveal_sealed_secret(&id, &oprf_key)
            .expect("value unseals with the OPRF key after restore");
        assert_eq!(&revealed[..], b"only-with-a-quorum");
        let wrong = crypto::SecretKey::generate().unwrap();
        assert!(
            restored.reveal_sealed_secret(&id, &wrong).is_err(),
            "single-device (wrong OPRF key) must fail after restore too"
        );
    }

    #[test]
    fn secret_create_and_delete_are_audited() {
        use crate::audit::AuditEventType;
        use crate::secret::{SecretKind, SecretRecord};
        let dir = tempdir().unwrap();
        let mut keep = create_test_keep(&dir.path().join("v"));
        keep.unlock("test-password-123").unwrap();

        let rec = SecretRecord::new("t".into(), SecretKind::Note, b"v".to_vec()).unwrap();
        let id = rec.id;
        keep.store_secret(&rec).unwrap();
        keep.delete_secret(&id).unwrap();

        let entries = keep.audit_read_all().unwrap();
        assert!(
            entries
                .iter()
                .any(|e| matches!(e.event_type, AuditEventType::SecretCreate)),
            "store_secret must emit a SecretCreate audit event"
        );
        assert!(
            entries
                .iter()
                .any(|e| matches!(e.event_type, AuditEventType::SecretDelete)),
            "delete_secret must emit a SecretDelete audit event"
        );
    }

    #[test]
    fn sealed_secret_create_and_reveal_are_audited() {
        use crate::audit::AuditEventType;
        let dir = tempdir().unwrap();
        let mut keep = create_test_keep(&dir.path().join("v"));
        keep.unlock("test-password-123").unwrap();

        let oprf_key = crypto::SecretKey::generate().unwrap();
        let record = crate::secret::SecretRecord::new(
            "t".into(),
            crate::secret::SecretKind::Note,
            b"quorum-only".to_vec(),
        )
        .unwrap();
        let rec = keep.store_sealed_secret(record, &oprf_key, 0).unwrap();

        // A wrong-key reveal must NOT audit (it never yields the value).
        let wrong = crypto::SecretKey::generate().unwrap();
        assert!(keep.reveal_sealed_secret(&rec.id, &wrong).is_err());
        // A successful reveal audits.
        keep.reveal_sealed_secret(&rec.id, &oprf_key).unwrap();

        let entries = keep.audit_read_all().unwrap();
        assert!(
            entries
                .iter()
                .any(|e| matches!(e.event_type, AuditEventType::SecretCreate)),
            "store_sealed_secret must emit a SecretCreate audit event"
        );
        let reveals = entries
            .iter()
            .filter(|e| matches!(e.event_type, AuditEventType::SecretReveal))
            .count();
        assert_eq!(
            reveals, 1,
            "exactly one SecretReveal (only the successful unseal), not the wrong-key attempt"
        );
    }

    /// Pin that backup + restore preserves every stored row type — not just
    /// keys (already covered by `test_backup_roundtrip`). #437's acceptance
    /// criterion is "verify in-place migration succeeds without data loss",
    /// and the migration unit underneath restore is the whole vault. A future
    /// refactor that drops shares, descriptors, or relay configs from the
    /// backup envelope would have shipped past the existing tests.
    #[test]
    fn backup_roundtrip_preserves_shares_descriptors_and_relay_config() {
        use crate::relay::{
            RelayConfig, StoredBunkerPermission, StoredPermissionDuration, GLOBAL_RELAY_KEY,
        };
        use crate::wallet::{WalletDescriptor, INITIAL_DESCRIPTOR_VERSION};

        let dir = tempdir().unwrap();
        let src_path = dir.path().join("src");
        let mut keep = create_test_keep(&src_path);
        keep.unlock("test-password-123").unwrap();

        // Populate every row type the backup envelope ships.
        let key_pubkey = keep.generate_key("primary").unwrap();
        let shares = keep
            .frost_split("primary", 2, 3, crate::frost::WalletChaincode::Random)
            .unwrap();
        assert_eq!(shares.len(), 3, "split should produce 3 shares");
        let group_pubkey = shares[0].metadata.group_pubkey;

        let descriptor = WalletDescriptor {
            group_pubkey,
            external_descriptor: format!("tr({})/0/*)", hex::encode(group_pubkey)),
            internal_descriptor: format!("tr({})/1/*)", hex::encode(group_pubkey)),
            network: "signet".into(),
            created_at: 1_700_000_000,
            device_registrations: Vec::new(),
            policy_hash: [0x22; 32],
            version: INITIAL_DESCRIPTOR_VERSION,
            previous_descriptor_hash: None,
            policy: None,
        };
        keep.store_wallet_descriptor(&descriptor).unwrap();

        let mut relay_cfg = RelayConfig::with_defaults(GLOBAL_RELAY_KEY);
        relay_cfg.bunker_permissions.push(StoredBunkerPermission {
            pubkey_hex: "a".repeat(64),
            name: "test-app".to_string(),
            permissions: 0b1111,
            auto_approve_kinds: vec![1, 7],
            duration: StoredPermissionDuration::Forever,
            connected_at: 1_700_000_000,
            timed_kind_grants: Vec::new(),
            explicitly_remembered: None,
            kinds_vetted: false,
            paired: false,
        });
        relay_cfg.auto_approve_kinds = vec![22242];
        keep.store_relay_config(&relay_cfg).unwrap();

        let backup_data = create_backup(&keep, "backup-passphrase-ok").unwrap();

        let dst_path = dir.path().join("dst");
        let info = restore_backup(
            &backup_data,
            "backup-passphrase-ok",
            &dst_path,
            "new-password-456",
        )
        .unwrap();
        assert_eq!(info.key_count, 1);
        assert_eq!(info.share_count, 3);
        assert_eq!(info.descriptor_count, 1);

        let mut restored = Keep::open(&dst_path).unwrap();
        restored.unlock("new-password-456").unwrap();

        // Key survived (already covered by test_backup_roundtrip but pin
        // alongside the new assertions so a failure localizes here).
        let keys = restored.list_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "primary");
        assert_eq!(keys[0].pubkey, key_pubkey);

        // All three shares survived with intact metadata.
        let restored_shares = restored.frost_list_shares().unwrap();
        assert_eq!(restored_shares.len(), 3);
        for share in &restored_shares {
            assert_eq!(share.metadata.group_pubkey, group_pubkey);
            assert_eq!(share.metadata.threshold, 2);
            assert_eq!(share.metadata.total_shares, 3);
        }

        // Descriptor survived with the same canonical hash.
        let restored_descs = restored.list_wallet_descriptors().unwrap();
        assert_eq!(restored_descs.len(), 1);
        assert_eq!(
            restored_descs[0].canonical_hash(),
            descriptor.canonical_hash(),
            "descriptor canonical hash must survive restore"
        );

        // Relay config + bunker grants survived (without this, every NIP-46
        // pre-grant would silently vanish on restore).
        let restored_cfg = restored
            .get_relay_config(&GLOBAL_RELAY_KEY)
            .unwrap()
            .expect("relay config must survive restore");
        assert_eq!(restored_cfg.bunker_permissions.len(), 1);
        assert_eq!(restored_cfg.bunker_permissions[0].name, "test-app");
        assert_eq!(restored_cfg.auto_approve_kinds, vec![22242]);
    }
}
