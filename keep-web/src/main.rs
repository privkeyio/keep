#![forbid(unsafe_code)]

mod api;
mod auth;
mod bunker;
mod state;
mod state_replication;
mod ws;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};

use axum::routing::{get, post};
use axum::Router;
use tokio::sync::{broadcast, Mutex};
use tower_http::services::{ServeDir, ServeFile};
use zeroize::Zeroizing;

use keep_core::Keep;

use crate::state::{AppState, BunkerInfo};

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

/// The key-spend policy a node serves: its own on the active node, and the
/// refusal on a standby, whose daily total would otherwise be a second one
/// for the same share.
fn active_only(
    standby: bool,
    policy: keep_frost_net::KeySpendPolicy,
    window: keep_frost_net::KeySpendWindow,
) -> (
    keep_frost_net::KeySpendPolicy,
    keep_frost_net::KeySpendWindow,
) {
    if !standby {
        return (policy, window);
    }
    if !policy.refuses_everything() {
        tracing::warn!(
            "KEEP_FROST_KEY_SPEND_* is ignored on a standby; only the active node co-signs \
             key-path spends"
        );
    }
    (
        keep_frost_net::KeySpendPolicy::default(),
        keep_frost_net::KeySpendWindow::daily(0),
    )
}

/// Where the active node keeps the group's daily key-path spend total. A
/// standby keeps none (see [`drop_saved_spend_totals`]).
fn key_spend_state(
    vault: &std::path::Path,
    standby: bool,
    clustered: bool,
) -> Option<keep_frost_net::KeySpendStateDir<'_>> {
    (!standby).then_some(keep_frost_net::KeySpendStateDir {
        dir: vault,
        may_have_taken_over: clustered,
    })
}

/// Drop every daily key-path spend total saved in `vault`, for any group and
/// not only the one served now, so that once promoted for any of them this
/// node starts from "spent", as a node in a cluster does without a saved
/// total, rather than from a total it last saw long ago. A standby does this
/// at startup, before it looks for a share, so setup mode does not skip it.
fn drop_saved_spend_totals(vault: &std::path::Path) -> Result<(), String> {
    let saved = keep_frost_net::key_spend_state_path(vault, &[0u8; 32]);
    let saved = saved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    let (prefix, suffix) = saved
        .split_once(&hex::encode([0u8; 32]))
        .ok_or("the key-path spend total has no group in its name")?;
    let entries = match std::fs::read_dir(vault) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        entries => entries.map_err(|e| format!("{}: {e}", vault.display()))?,
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", vault.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let group = name
            .strip_prefix(prefix)
            .and_then(|n| n.strip_suffix(suffix));
        if group.is_some_and(|g| g.len() == 64 && g.bytes().all(|b| b.is_ascii_hexdigit())) {
            match std::fs::remove_file(entry.path()) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("{}: {e}", entry.path().display()));
                }
                _ => {}
            }
        }
    }
    // An unlink a crash undoes would bring back a total from before the
    // demotion.
    keep_core::fsync_dir(&vault.join(&saved)).map_err(|e| format!("{}: {e}", vault.display()))
}

/// Where and how much this co-signer approves key-path spends of the group's
/// taproot outputs for, from `KEEP_FROST_KEY_SPEND_TO` (comma-separated
/// addresses), `KEEP_FROST_KEY_SPEND_MAX_SATS`, `KEEP_FROST_KEY_SPEND_MAX_FEE_SATS`
/// and `KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS`, all four set together or none for
/// the default that refuses every spend, plus `KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR`,
/// the wallet's external descriptor, for change to its own branch to need no
/// listed address, `KEEP_FROST_KEY_SPEND_CHANGE_FROM`, the wallet's next change
/// index (default 0), and `KEEP_FROST_KEY_SPEND_CHANGE_LOOKAHEAD`, how many
/// unused change addresses the wallet keeps ahead of it (Knots' `-keypool`,
/// default 1000). The descriptor must be `group_pubkey`'s own.
/// With `state`, the daily total is kept in the vault directory.
fn key_spend_policy(
    var: impl Fn(&str) -> Option<String>,
    group_pubkey: &[u8; 32],
    state: Option<keep_frost_net::KeySpendStateDir<'_>>,
) -> Result<
    (
        keep_frost_net::KeySpendPolicy,
        keep_frost_net::KeySpendWindow,
    ),
    String,
> {
    let set = |key: &str| {
        var(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let sats = |key: &str| {
        set(key)
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| format!("{key} must be a whole number of sats, not {v:?}"))
            })
            .transpose()
    };
    let to: Vec<String> = set("KEEP_FROST_KEY_SPEND_TO")
        .map(|v| {
            v.split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let max = sats("KEEP_FROST_KEY_SPEND_MAX_SATS")?;
    let max_fee = sats("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS")?;
    let max_daily = sats("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS")?;
    let change = set("KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR");
    let index = |key: &str| {
        set(key)
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|_| format!("{key} must be a whole number, not {v:?}"))
            })
            .transpose()
    };
    let from = index("KEEP_FROST_KEY_SPEND_CHANGE_FROM")?;
    let lookahead = index("KEEP_FROST_KEY_SPEND_CHANGE_LOOKAHEAD")?;
    use keep_frost_net::KeySpendConfigError as E;
    keep_frost_net::KeySpendPolicy::from_config(
        &to,
        max,
        max_fee,
        max_daily,
        change.as_deref(),
        from,
        lookahead,
        group_pubkey,
        state,
    )
    .map_err(|e| match e {
        E::Zero => "a zero KEEP_FROST_KEY_SPEND_MAX_SATS, _MAX_FEE_SATS or _MAX_DAILY_SATS \
                    refuses every key-path spend; unset them all for that, or give bounds \
                    to spend within"
            .into(),
        E::Partial => "KEEP_FROST_KEY_SPEND_TO, _MAX_SATS, _MAX_FEE_SATS and _MAX_DAILY_SATS \
                       go together, _CHANGE_DESCRIPTOR needs them and _CHANGE_FROM and \
                       _CHANGE_LOOKAHEAD need _CHANGE_DESCRIPTOR; with any one missing every key-path spend is \
                       refused, so unset them all to mean that"
            .into(),
        E::ChangeLookahead => format!(
            "KEEP_FROST_KEY_SPEND_CHANGE_LOOKAHEAD must be from 1 to {}",
            keep_frost_net::MAX_CHANGE_LOOKAHEAD
        ),
        E::ChangeFrom => "KEEP_FROST_KEY_SPEND_CHANGE_FROM must be below 2147483648".into(),
        E::State(e) => format!("the saved key-path spend total: {e}"),
        E::Destination(e) => format!("KEEP_FROST_KEY_SPEND_TO: {e}"),
        E::ChangeDescriptor(e) => format!("KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR: {e}"),
    })
}

/// Reads a secret from `{key}_FILE` (preferred) or the `{key}` env var. A file
/// keeps the secret off the process environment (which leaks via /proc,
/// container inspection, and crash dumps). Warns if the file is group/world
/// accessible.
pub(crate) fn secret_from(key: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Ok(path) = std::env::var(format!("{key}_FILE")) {
        let path = path.trim();
        if !path.is_empty() {
            return Ok(Some(read_secret_file(path)?));
        }
    }
    Ok(std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty()))
}

fn read_secret_file(path: &str) -> Result<String, Box<dyn std::error::Error>> {
    // The symlink/regular-file guard and the permission check are Unix-only
    // (keep-web runs on Linux/StartOS); on other platforms the file is read
    // plainly so the workspace still builds (e.g. Windows CI).
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let p = std::path::Path::new(path);
        // Refuse a planted symlink (or any non-regular file) at the final
        // component: following it would let whoever can create it redirect the
        // read to an attacker-known file whose contents keep-web would then adopt
        // as the secret (e.g. the admin bearer token gating share export).
        // `symlink_metadata` does not traverse the final component. Mirrors the
        // persisted-token reader `state::read_auth_token`.
        let md = std::fs::symlink_metadata(p)?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(format!("secret file {path} must be a regular file, not a symlink").into());
        }
        let mode = md.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            // Group/world-WRITABLE: an attacker could rewrite the secret (admin
            // token, vault password) in place, an integrity hole the symlink
            // guard does not cover. Refuse, mirroring the vault-directory guard.
            return Err(format!(
                "secret file {path} is group/world-writable (mode {mode:o}); refusing to read it"
            )
            .into());
        }
        if mode & 0o044 != 0 {
            // Merely group/world-READABLE is advisory hygiene, not a redirect or
            // integrity hole: these files are operator-provided and their mode
            // legitimately varies (e.g. a 0640 root-managed secret), so warn.
            tracing::warn!(
                path,
                mode = format!("{mode:o}"),
                "secret file is group/world-readable; tighten to 0600"
            );
        }
        // Reopen and confirm the opened file is the one just stat'd, closing the
        // window where the path is swapped for a symlink between lstat and open.
        let mut f = std::fs::File::open(p)?;
        let opened = f.metadata()?;
        if opened.ino() != md.ino() || opened.dev() != md.dev() {
            return Err(format!("secret file {path} changed while being read; refusing").into());
        }
        let mut s = String::new();
        f.read_to_string(&mut s)?;
        Ok(s.trim().to_string())
    }
    #[cfg(not(unix))]
    {
        Ok(std::fs::read_to_string(path)?.trim().to_string())
    }
}

/// Read an operator-provisioned admin token from systemd's `$CREDENTIALS_DIRECTORY`
/// (`LoadCredential=keep-web-auth-token:...`), if present. Returns `Ok(None)` when
/// the directory is not set by systemd or holds no such credential, so the caller
/// falls through to the persisted-token path. A present-but-empty credential is an
/// operator error and fails startup rather than serving an unmatchable token.
fn credential_dir_token() -> Result<Option<String>, Box<dyn std::error::Error>> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    credential_token_at(dir.as_deref())
}

const CREDENTIAL_NAME: &str = "keep-web-auth-token";

/// Read the admin token from a systemd credentials directory, if `dir` is set and
/// holds the credential. Split from the env lookup so it is unit-testable.
fn credential_token_at(
    dir: Option<&std::path::Path>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(dir) = dir else {
        return Ok(None);
    };
    let path = dir.join(CREDENTIAL_NAME);
    // Distinguish a genuinely absent credential (fall through to the persisted
    // token) from a stat failure such as EACCES: `Path::exists` collapses both to
    // false, which would silently mint a fallback token when a credential is
    // present but unreadable. Fail closed on anything other than NotFound.
    match path.try_exists() {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(e) => return Err(e.into()),
    }
    let token = read_secret_file(&path.to_string_lossy())?;
    if token.is_empty() {
        return Err(format!(
            "systemd credential {CREDENTIAL_NAME} is present but empty; provide a token or remove it"
        )
        .into());
    }
    Ok(Some(token))
}

/// Resolve the optional shared cluster data key (keep-state replication). Reads via
/// `secret_from` so `KEEP_STORAGE_KEY_FILE` is honored (keeps the raw key off the
/// process environment, like the password and JWT key). Returns `None` when unset,
/// `Err` when set but malformed so a misconfigured cluster node fails loudly instead
/// of silently creating a non-replicable vault.
fn shared_data_key_from_env() -> Result<Option<Zeroizing<[u8; 32]>>, Box<dyn std::error::Error>> {
    // Zeroize our copy of the hex on drop; it decodes to the raw record-encryption key.
    let Some(hex_key) = secret_from("KEEP_STORAGE_KEY")?.map(Zeroizing::new) else {
        return Ok(None);
    };
    Ok(Some(parse_shared_data_key(&hex_key)?))
}

/// Decode a 32-byte shared data key from hex. Rejects malformed hex, the wrong
/// length, and an all-zero key so a misconfigured node fails loudly. The generic
/// hex error avoids echoing the malformed key material back into logs.
fn parse_shared_data_key(raw: &str) -> Result<Zeroizing<[u8; 32]>, Box<dyn std::error::Error>> {
    let decoded =
        Zeroizing::new(hex::decode(raw).map_err(|_| "KEEP_STORAGE_KEY is not valid hex")?);
    if decoded.len() != 32 {
        return Err("KEEP_STORAGE_KEY must be 32 bytes (64 hex chars)".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    if key.iter().all(|&b| b == 0) {
        return Err("KEEP_STORAGE_KEY must not be all zero".into());
    }
    Ok(key)
}

/// Minimum length for an operator-configured admin bearer token. A shorter token
/// is online-brute-forceable at request rate, so the daemon refuses to start
/// rather than serve a weak credential. The token the daemon mints is 64 hex
/// chars; a configured value may be a passphrase, so this is a character floor,
/// not a hex-shape check.
const MIN_CONFIGURED_TOKEN_CHARS: usize = 32;

/// Validate a configured `KEEP_WEB_AUTH_TOKEN[_FILE]` value: reject empty or
/// too-short. `AuthToken::new` trims, so the trimmed value is what becomes the
/// credential and what is measured here.
fn check_configured_token(token: &str) -> Result<(), Box<dyn std::error::Error>> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(
            "KEEP_WEB_AUTH_TOKEN[_FILE] is set but empty; unset it or provide a token".into(),
        );
    }
    let len = trimmed.chars().count();
    if len < MIN_CONFIGURED_TOKEN_CHARS {
        return Err(format!(
            "KEEP_WEB_AUTH_TOKEN[_FILE] is too short ({len} chars); the admin bearer token must be at least {MIN_CONFIGURED_TOKEN_CHARS} characters"
        )
        .into());
    }
    Ok(())
}

/// Fail closed when a fresh vault is about to be created for a node that joins a keep-state
/// replication cluster (`KEEP_STATE_RELAY` set) without the shared cluster data key. Such a vault
/// would be created with a per-node RANDOM key and could never decrypt records replicated by its
/// peers, so the node would silently consume cluster state it cannot read. Enforced only on create:
/// an existing vault already has its data key baked in, so a restart without `KEEP_STORAGE_KEY` is
/// fine.
fn check_cluster_vault_key(has_shared_key: bool, joins_cluster: bool) -> Result<(), String> {
    if joins_cluster && !has_shared_key {
        return Err(
            "KEEP_STATE_RELAY is set, so this node joins a keep-state replication cluster \
             and needs the shared cluster data key to decrypt records replicated by its peers, but \
             KEEP_STORAGE_KEY[_FILE] is not set. Set KEEP_STORAGE_KEY to the cluster's shared data \
             key, or unset KEEP_STATE_RELAY to run this node standalone."
                .into(),
        );
    }
    Ok(())
}

// Two so a relay refused at startup does not stop the co-signer; see README.
const DEFAULT_RELAYS: &str = "wss://bucket.coracle.social,wss://nos.lol";

fn parse_relays(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Resolve the FROST group to co-sign for. Precedence: an explicit
/// `KEEP_FROST_GROUP` npub, then the persisted active-share selection (the same
/// key keep-desktop/keep-android use), then the first group present (which is
/// persisted as the new default). The operator can switch the active group from
/// the Web Admin. `Ok(None)` means genuine first-run (no shares → setup mode);
/// `Err` only for a malformed `KEEP_FROST_GROUP` npub.
fn resolve_group(
    keep: &Keep,
    explicit: Option<&str>,
) -> Result<Option<([u8; 32], String)>, String> {
    if let Some(npub) = explicit {
        let bytes = keep_core::keys::npub_to_bytes(npub)
            .map_err(|e| format!("invalid KEEP_FROST_GROUP npub: {e}"))?;
        return Ok(Some((bytes, npub.to_string())));
    }
    let shares = match keep.frost_list_shares() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "frost_list_shares failed; treating as no shares");
            Vec::new()
        }
    };
    let mut groups: Vec<[u8; 32]> = shares.iter().map(|s| s.metadata.group_pubkey).collect();
    groups.sort();
    groups.dedup();
    if groups.is_empty() {
        return Ok(None);
    }
    // Honor the operator's persisted selection: the same active-share key that
    // keep-desktop and keep-android use, if it still names a held group.
    if let Some(active_hex) = keep.get_active_share_key() {
        if let Some(g) = groups.iter().find(|g| hex::encode(g) == active_hex) {
            return Ok(Some((*g, keep_core::keys::bytes_to_npub(g))));
        }
    }
    // No valid selection: default to the first group and persist it, so the box
    // co-signs immediately instead of erroring on ambiguity. The operator can
    // switch which group is served from the Web Admin.
    let g = groups[0];
    if let Err(e) = keep.set_active_share_key(Some(&hex::encode(g))) {
        tracing::warn!(error = %e, "failed to persist default active group");
    }
    Ok(Some((g, keep_core::keys::bytes_to_npub(&g))))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    keep_frost_net::install_default_crypto_provider();

    let vault_path = PathBuf::from(env_or("KEEP_PATH", "/data"));
    let bunker_relays = parse_relays(&env_or(
        "KEEP_BUNKER_RELAY",
        &env_or("KEEP_RELAY", DEFAULT_RELAYS),
    ));
    let frost_group = std::env::var("KEEP_FROST_GROUP").ok();
    // Fail-closed: signing is off until the operator explicitly enables it
    // (env at boot or the live kill switch).
    let auto_approve = env_or("KEEP_FROST_AUTO_APPROVE", "false") == "true";
    let ui_dir = PathBuf::from(env_or("KEEP_WEB_UI_DIR", "ui/dist"));
    // Loopback by default: the admin API controls signing, so binding every
    // interface has to be a deliberate choice (containers set this explicitly).
    let listen: SocketAddr = env_or("KEEP_WEB_LISTEN", "127.0.0.1:8080").parse()?;
    let password = secret_from("KEEP_PASSWORD")?
        .ok_or("KEEP_PASSWORD or KEEP_PASSWORD_FILE must be set for headless unlock")?;

    // Read once, before vault creation: whether this node joins a keep-state replication cluster.
    // Reused below to actually wire replication.
    let state_relay = std::env::var("KEEP_STATE_RELAY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // A standby holds the same share as the active node but its own daily
    // total, so it co-signing key-path spends would let a member spend each
    // node's total in turn. Only the active node approves them.
    let standby = state_relay.is_some() && env_or("KEEP_STATE_ROLE", "active") != "active";

    // First-run provisioning: create the vault if this is a fresh install
    // (e.g. first StartOS boot) rather than crashing.
    let mut keep = match Keep::open(&vault_path) {
        Ok(k) => k,
        Err(keep_core::error::KeepError::NotFound(_)) => {
            tracing::info!(path = %vault_path.display(), "no vault found; creating");
            let shared_key = shared_data_key_from_env()?;
            // Fail closed before creating a random-key vault a cluster node could never read from.
            check_cluster_vault_key(shared_key.is_some(), state_relay.is_some())?;
            match shared_key {
                Some(key) => {
                    tracing::info!(
                        "creating vault with shared cluster data key (keep-state replication)"
                    );
                    Keep::create_with_shared_data_key(
                        &vault_path,
                        &password,
                        keep_core::crypto::Argon2Params::DEFAULT,
                        key,
                    )?
                }
                None => {
                    tracing::info!(
                        "KEEP_STORAGE_KEY not set; creating vault with a per-node random data key (non-replicable)"
                    );
                    Keep::create(&vault_path, &password)?
                }
            }
        }
        Err(e) => return Err(e.into()),
    };
    keep.unlock(&password)?;
    // Once the vault is this node's, so a standby pointed at another node's
    // vault is refused before it can drop that node's totals.
    if standby {
        drop_saved_spend_totals(&vault_path)?;
    }
    tracing::info!(path = %vault_path.display(), "vault unlocked");

    let (events, _) = broadcast::channel(256);
    let approvals = Arc::new(StdMutex::new(HashMap::new()));
    // Kill switch shared with the co-signer policy. A persisted toggle (set via
    // the live kill switch) wins; otherwise fall back to the boot default so a
    // restart doesn't silently re-enable signing.
    let signing_flag_path = state::signing_flag_path(&vault_path);
    let initial_enabled = state::read_signing_flag(&signing_flag_path).unwrap_or(auto_approve);
    let signing_enabled = Arc::new(std::sync::atomic::AtomicBool::new(initial_enabled));
    // Set if the active share is deleted at runtime; bars re-enabling signing.
    let signer_retired = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Resolve which FROST group this node co-signs for: an explicit
    // KEEP_FROST_GROUP, otherwise the single group present in the vault.
    // Auto-resolution avoids the chicken-and-egg of needing the group npub
    // before the share has been imported.
    let resolved_group = resolve_group(&keep, frost_group.as_deref())?;

    // Single-key mode puts the full primary key on this box (no threshold
    // security), so it requires both the opt-in flag and an explicit
    // acknowledgement to guard against accidental enablement.
    let allow_single_key = env_or("KEEP_ALLOW_SINGLE_KEY", "false") == "true";
    let single_key_ack = env_or("KEEP_SINGLE_KEY_ACK", "") == "i-understand";
    if allow_single_key && !single_key_ack {
        tracing::warn!(
            "KEEP_ALLOW_SINGLE_KEY set without KEEP_SINGLE_KEY_ACK=i-understand; refusing single-key mode"
        );
    }
    let single_key = allow_single_key && single_key_ack;

    let require_pinned = keep_frost_net::env_requests_strict_pinning();
    let pin_store = bunker::open_pin_store(&vault_path, require_pinned);
    let frost_relays = parse_relays(&env_or("KEEP_FROST_RELAY", ""));
    let frost_relays = if frost_relays.is_empty() {
        bunker_relays.clone()
    } else {
        frost_relays
    };
    let pin_relays = pin_relays(
        &frost_relays,
        &bunker_relays,
        single_key && resolved_group.is_none(),
    );

    let mut node = None;
    let mut active_identifier = None;
    let live_vault: Arc<std::sync::OnceLock<Arc<Mutex<Keep>>>> = Arc::default();
    let (learned_tx, mut learned_rx) = tokio::sync::mpsc::unbounded_channel();
    let learned_group = resolved_group
        .as_ref()
        .map(|(group_pubkey, _)| *group_pubkey);
    let bunker_info = if let Some((group_pubkey, group_npub)) = resolved_group {
        match keep.frost_get_share(&group_pubkey) {
            Ok(share) => {
                active_identifier = Some(share.metadata.identifier);
                let bunker_secret = state::load_or_create_bunker_secret(&vault_path)?;
                let transport_key = state::load_or_create_transport_key(&vault_path)?;
                // After every other step that can fail before serving, so a
                // start that fails writes no takeover marker into the saved
                // spend total.
                let policy = key_spend_policy(
                    |k| std::env::var(k).ok(),
                    &group_pubkey,
                    key_spend_state(&vault_path, standby, state_relay.is_some()),
                );
                // A rejected spending policy is a completed failure like a
                // rejected pin: restarting cannot fix it, so it leaves the
                // admin UI up to say why while nothing signs.
                let started = match (policy, pin_store.clone()) {
                    (Err(policy), Err(pins)) => {
                        Err(bunker::StartupError::Failed(format!("{policy}; {pins}")))
                    }
                    (Err(e), _) | (_, Err(e)) => Err(bunker::StartupError::Failed(e)),
                    (Ok((key_spend, key_spend_window)), Ok(pin_store)) => {
                        let (key_spend, key_spend_window) =
                            active_only(standby, key_spend, key_spend_window);
                        bunker::spawn_network_frost(
                            bunker::NetworkConfig {
                                share,
                                group_pubkey,
                                group_npub: group_npub.clone(),
                                frost_relays,
                                bunker_relays,
                                enabled: signing_enabled.clone(),
                                bunker_secret,
                                transport_key,
                                learned_verifying_shares: learned_tx,
                                pin_store,
                                key_spend,
                                key_spend_window,
                                wallet_descriptors: wallet_descriptor_source(
                                    keep.list_all_wallet_descriptor_versions().ok(),
                                    live_vault.clone(),
                                ),
                            },
                            events.clone(),
                            approvals.clone(),
                        )
                    }
                };
                match started {
                    Ok(handle) => {
                        node = Some(handle.node);
                        handle.info
                    }
                    // A timed-out startup thread may still be alive, so exit and
                    // let the supervisor's restart tear it down and retry
                    // (timeouts are usually transient). Relays that were only
                    // unreachable (network not up yet at boot, a relay outage)
                    // also exit, since serving failed mode would never retry;
                    // the supervisor's restart delay paces the retries.
                    Err(
                        bunker::StartupError::TimedOut(e) | bunker::StartupError::Unreachable(e),
                    ) => {
                        return Err(format!("failed to start co-signer: {e}").into());
                    }
                    // A completed failure (e.g. a rejected certificate probe)
                    // would only crash-loop and hide the reason, so serve the
                    // admin UI anyway: nothing signs and /api/health reports it.
                    Err(bunker::StartupError::Failed(e)) => {
                        tracing::error!(error = %e, "failed to start co-signer; serving the admin UI without it");
                        BunkerInfo::cosigner_failed(Some(group_npub), e)
                    }
                }
            }
            Err(_) => {
                tracing::warn!(group = %group_npub, "group configured but no share present; setup mode");
                BunkerInfo::setup()
            }
        }
    } else if single_key && keep.keyring().get_primary().is_some() {
        // Explicit opt-in: sign with the vault's primary key alone (no
        // threshold security: the full key lives on this box).
        tracing::warn!("KEEP_ALLOW_SINGLE_KEY set; single-key bunker (no threshold security)");
        // Transfer ownership of the keyring into the bunker thread; `keep`'s
        // keyring is intentionally left empty afterwards (the bunker is the
        // only thing that signs in this mode; don't read keep.keyring() below).
        let keyring = Arc::new(Mutex::new(std::mem::take(keep.keyring_mut())));
        let bunker_secret = state::load_or_create_bunker_secret(&vault_path)?;
        let pin_store = pin_store
            .clone()
            .map_err(|e| format!("failed to start bunker: {e}"))?;
        match bunker::spawn_single_key(
            keyring,
            bunker_relays,
            bunker_secret,
            events.clone(),
            approvals.clone(),
            pin_store,
        ) {
            Ok(info) => info,
            // As for the network co-signer: retry a transient failure by
            // exiting, and serve the admin UI on a completed one (e.g. a pin
            // mismatch) so the operator can repair it.
            Err(bunker::StartupError::TimedOut(e) | bunker::StartupError::Unreachable(e)) => {
                return Err(format!("failed to start bunker: {e}").into());
            }
            Err(bunker::StartupError::Failed(e)) => {
                tracing::error!(error = %e, "failed to start bunker; serving the admin UI without it");
                BunkerInfo::cosigner_failed(None, e)
            }
        }
    } else {
        // Nothing to sign with yet: serve the admin UI so the operator can
        // import a share, then restart the service to start the co-signer.
        tracing::info!("no FROST share available; serving in setup mode");
        BunkerInfo::setup()
    };
    let keep = Arc::new(Mutex::new(keep));
    let _ = live_vault.set(keep.clone());
    if let Some(group_pubkey) = learned_group {
        let keep = keep.clone();
        tokio::spawn(async move {
            while let Some((share_index, verifying_shares)) = learned_rx.recv().await {
                if let Err(e) = keep.lock().await.frost_store_verifying_shares(
                    &group_pubkey,
                    share_index,
                    &verifying_shares,
                ) {
                    tracing::error!(error = %e, "failed to store learned verifying shares");
                }
            }
        });
    }

    // keep-state replication over the mesh relay (opt-in via KEEP_STATE_RELAY, e.g. the on-box wisp).
    // The active publishes each vault-state write under a shared cluster identity; a standby consumes
    // and reconstructs. The relay is a trusted local/mesh address, so it is validated with the
    // allow-internal guard (a mesh IP is not public), and ws:// still needs KEEP_ALLOW_WS=1.
    if let Some(state_relay) = state_relay {
        keep_core::relay::validate_relay_url_allow_internal(&state_relay)
            .map_err(|e| format!("KEEP_STATE_RELAY invalid: {e}"))?;
        let identity = state_replication::load_state_identity()?;
        let role = env_or("KEEP_STATE_ROLE", "active");
        state_replication::spawn(keep.clone(), state_relay, identity, &role).await?;
        tracing::info!(role = %role, "keep-state replication enabled");
    }

    tracing::info!(mode = %bunker_info.mode, "started");

    let relay_pins = relay_pin_api(pin_store, pin_relays, &bunker_info, events.clone());

    let state = AppState {
        keep,
        bunker: bunker_info,
        active_identifier,
        events,
        approvals,
        ws_tickets: state::TicketStore::default(),
        signing_enabled,
        signer_retired,
        signing_flag_path,
        node,
        switching: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };

    let serve_index = ServeFile::new(ui_dir.join("index.html"));
    let static_files = ServeDir::new(&ui_dir).fallback(serve_index);

    // Fail-closed bearer-token gate on every sensitive /api/* route.
    // Configured token wins; otherwise fall back to one persisted in the vault
    // directory at 0600. Never generated-and-logged: this token authorizes
    // share export, so the journal is the wrong place for it.
    let auth_token = match secret_from("KEEP_WEB_AUTH_TOKEN")? {
        // secret_from only filters empties on the env-var branch, so an empty
        // KEEP_WEB_AUTH_TOKEN_FILE arrives here as Some(""). Reject that, and any
        // token below the minimum length, loudly at boot rather than serving a
        // weak or unusable credential.
        Some(t) => {
            check_configured_token(&t)?;
            tracing::info!("auth token configured; bearer auth required on all endpoints");
            auth::AuthToken::new(t)
        }
        None => {
            // Prefer an operator-provisioned credential from systemd's
            // $CREDENTIALS_DIRECTORY (LoadCredential=): read-only and never
            // written into the vault directory or a vault backup.
            if let Some(token) = credential_dir_token()? {
                tracing::info!("auth token loaded from systemd credentials directory");
                auth::AuthToken::new(token)
            } else {
                // Persist a generated token, preferring a state directory OUTSIDE
                // the vault ($STATE_DIRECTORY, systemd StateDirectory=) so a
                // whole-directory vault backup does not carry this
                // share-equivalent admin credential.
                let state_dir = std::env::var_os("STATE_DIRECTORY")
                    .and_then(|d| std::env::split_paths(&d).next());
                let (token, token_path, in_vault) =
                    state::resolve_persisted_auth_token(state_dir.as_deref(), &vault_path)?;
                if in_vault {
                    tracing::warn!(
                        path = %token_path.display(),
                        "no auth token configured and no state or credentials directory available; \
                         persisted the admin token INSIDE the vault directory, so filesystem backups \
                         (tar, rsync, VM/volume snapshots) will carry a live admin credential. Set \
                         KEEP_WEB_AUTH_TOKEN_FILE, systemd StateDirectory=, or LoadCredential= to keep \
                         it out of the vault backup."
                    );
                } else {
                    tracing::info!(
                        path = %token_path.display(),
                        "no auth token configured; using the one persisted outside the vault directory"
                    );
                }
                auth::AuthToken::new(token)
            }
        }
    };

    let authed = authed_router(state.clone(), relay_pins, auth_token);

    // Unauthenticated: health for StartOS/Docker probes; the WS upgrade gates
    // itself on a single-use ticket (minted via the authed /api/ws-ticket) so
    // the durable token never appears in a URL or proxy access log.
    let public = Router::new()
        .route("/api/health", get(api::health))
        .route("/api/events", get(ws::events))
        .with_state(state);

    let app = with_security_headers(public.merge(authed).fallback_service(static_files));

    tracing::info!(%listen, "serving web admin");
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// The co-signer's source for `group`'s stored wallet versions. Once `live`
/// holds the vault it reads the vault, so a version replicated in later is
/// known. Before that, and whenever the vault is held by another task or
/// cannot be read, it answers with the versions it last read, starting from
/// `snapshot`, read before the node started. Only with neither is the store
/// reported unavailable.
fn wallet_descriptor_source(
    snapshot: Option<Vec<keep_core::wallet::WalletDescriptor>>,
    live: Arc<std::sync::OnceLock<Arc<Mutex<Keep>>>>,
) -> keep_frost_net::WalletDescriptorSource {
    let last_read = StdMutex::new(snapshot);
    Arc::new(move |group: &[u8; 32]| {
        let read = live.get().and_then(|keep| {
            keep.try_lock()
                .ok()?
                .list_all_wallet_descriptor_versions()
                .ok()
        });
        let mut last_read = last_read.lock().unwrap_or_else(|p| p.into_inner());
        if read.is_some() {
            *last_read = read;
        }
        last_read
            .as_ref()
            .map(|versions| {
                versions
                    .iter()
                    .filter(|d| &d.group_pubkey == group)
                    .cloned()
                    .collect()
            })
            .ok_or(keep_frost_net::DescriptorLookupUnavailable)
    })
}

/// The relays whose pins the admin API may read or change. A single-key
/// bunker uses no FROST relay.
fn pin_relays(frost_relays: &[String], bunker_relays: &[String], single_key: bool) -> Vec<String> {
    if single_key {
        bunker::merged_relays(&[], bunker_relays)
    } else {
        bunker::merged_relays(frost_relays, bunker_relays)
    }
}

/// The admin API's view of the pins: every configured relay may be read or
/// changed, and the ones the running co-signer uses apply a change live.
fn relay_pin_api(
    store: Result<Arc<keep_frost_net::RelayPinStore>, String>,
    pin_relays: Vec<String>,
    bunker_info: &BunkerInfo,
    events: broadcast::Sender<state::Event>,
) -> api::RelayPinApi {
    let active = bunker::merged_relays(&bunker_info.frost_relays, &bunker_info.bunker_relays);
    api::RelayPinApi::new(store, pin_relays, active, events)
}

/// Every route behind the bearer token.
fn authed_router(
    state: AppState,
    relay_pins: api::RelayPinApi,
    auth_token: auth::AuthToken,
) -> Router {
    Router::new()
        .route("/api/bunker", get(api::bunker))
        .route("/api/shares", get(api::shares))
        .route("/api/shares/import", post(api::import_share))
        .route("/api/shares/export", post(api::export_share))
        .route("/api/shares/delete", post(api::delete_share))
        .route("/api/shares/rename", post(api::rename_share))
        .route("/api/active-group", post(api::set_active_group))
        .route("/api/signing-log", get(api::signing_log))
        .route("/api/peers", get(api::peers))
        .route(
            "/api/killswitch",
            get(api::killswitch_status).post(api::set_killswitch),
        )
        .route("/api/approvals/{id}", post(api::resolve_approval))
        .route("/api/ws-ticket", post(api::ws_ticket))
        .with_state(state)
        .merge(api::relay_pin_routes(relay_pins))
        .layer(axum::middleware::from_fn_with_state(
            auth_token,
            auth::require_auth,
        ))
}

/// The UI loads only its own bundled script, stylesheet and images and talks
/// only to this origin. The policy refuses inline and injected script and
/// framing, and limits where the page can fetch or connect. It does not stop a
/// script that does run from navigating away with the token, so keeping script
/// out is what it is for.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; object-src 'none'; \
     base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

fn with_security_headers(app: Router) -> Router {
    use axum::http::{header, HeaderValue};
    use tower_http::set_header::SetResponseHeaderLayer;
    app.layer(SetResponseHeaderLayer::overriding(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    ))
    .layer(SetResponseHeaderLayer::overriding(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    ))
    .layer(SetResponseHeaderLayer::overriding(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keep_core::Keep;
    use tempfile::tempdir;

    fn policy_from(
        vars: &[(&str, &str)],
    ) -> Result<
        (
            keep_frost_net::KeySpendPolicy,
            keep_frost_net::KeySpendWindow,
        ),
        String,
    > {
        policy_for(vars, &group_xpub().1)
    }

    fn policy_for(
        vars: &[(&str, &str)],
        group: &[u8; 32],
    ) -> Result<
        (
            keep_frost_net::KeySpendPolicy,
            keep_frost_net::KeySpendWindow,
        ),
        String,
    > {
        key_spend_policy(
            |k| {
                vars.iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            },
            group,
            None,
        )
    }

    /// A group's xpub and its x-only key, from a fixed seed.
    fn group_xpub() -> (bitcoin::bip32::Xpub, [u8; 32]) {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let xpub = (0u8..)
            .map(|seed| {
                let xpriv =
                    bitcoin::bip32::Xpriv::new_master(bitcoin::NetworkKind::Test, &[seed; 32])
                        .unwrap();
                bitcoin::bip32::Xpub::from_priv(&secp, &xpriv)
            })
            .find(|xpub| xpub.public_key.serialize()[0] == 0x02)
            .unwrap();
        let key = xpub.public_key.x_only_public_key().0.serialize();
        (xpub, key)
    }

    const TO: &str = "bcrt1pastjh95xrvkyrtwhhpnhpgnlul99um0dc3phhx06fucd8v5k63rqlc09pr";

    #[test]
    fn key_spend_policy_takes_the_groups_change_descriptor() {
        let (xpub, group) = group_xpub();
        let descriptor = format!("tr({xpub}/0/*)");
        let all = [
            ("KEEP_FROST_KEY_SPEND_TO", TO),
            ("KEEP_FROST_KEY_SPEND_MAX_SATS", "100000"),
            ("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS", "1000"),
            ("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS", "500000"),
            ("KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR", &descriptor[..]),
        ];
        assert!(!policy_for(&all, &group).unwrap().0.refuses_everything());
        let err = policy_for(&all, &[3u8; 32]).map(|_| ()).unwrap_err();
        assert!(
            err.starts_with("KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR:") && err.contains("group"),
            "{err}"
        );
        let alone = [("KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR", &descriptor[..])];
        let err = policy_for(&alone, &group).map(|_| ()).unwrap_err();
        assert!(err.contains("go together"), "{err}");
    }

    // A promoted standby must not resume a total it saved while it was
    // active and has not seen since: it would hand out the day's spends the
    // node that took over from it had already approved.
    #[test]
    fn only_the_active_node_keeps_the_key_spend_total() {
        let dir = tempdir().unwrap();
        let (_, group) = group_xpub();
        let path = keep_frost_net::key_spend_state_path(dir.path(), &group);
        let state = key_spend_state(dir.path(), false, true).unwrap();
        assert!(state.may_have_taken_over);
        assert!(
            !key_spend_state(dir.path(), false, false)
                .unwrap()
                .may_have_taken_over
        );
        assert!(key_spend_state(dir.path(), true, true).is_none());

        std::fs::write(&path, b"{}").unwrap();
        let other = keep_frost_net::key_spend_state_path(dir.path(), &[7u8; 32]);
        std::fs::write(&other, b"{}").unwrap();
        let unrelated = dir.path().join("keep.db");
        std::fs::write(&unrelated, b"x").unwrap();
        let notes = dir.path().join("key-spend-notes.json");
        std::fs::write(&notes, b"x").unwrap();
        drop_saved_spend_totals(dir.path()).unwrap();
        assert!(!path.exists(), "a standby drops the total it kept");
        assert!(!other.exists(), "and any other group's");
        assert!(unrelated.exists());
        assert!(notes.exists(), "only a group's total is dropped");
        drop_saved_spend_totals(dir.path()).unwrap();
        drop_saved_spend_totals(&dir.path().join("missing")).unwrap();
    }

    #[test]
    fn key_spend_change_lookahead_is_a_bounded_number() {
        let (xpub, group) = group_xpub();
        let descriptor = format!("tr({xpub}/0/*)");
        let with = |from: &str, lookahead: &str| {
            policy_for(
                &[
                    ("KEEP_FROST_KEY_SPEND_TO", TO),
                    ("KEEP_FROST_KEY_SPEND_MAX_SATS", "100000"),
                    ("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS", "1000"),
                    ("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS", "500000"),
                    ("KEEP_FROST_KEY_SPEND_CHANGE_DESCRIPTOR", &descriptor[..]),
                    ("KEEP_FROST_KEY_SPEND_CHANGE_FROM", from),
                    ("KEEP_FROST_KEY_SPEND_CHANGE_LOOKAHEAD", lookahead),
                ],
                &group,
            )
            .map(|_| ())
        };
        assert!(with("1500", "2000").is_ok());
        assert!(with("", "").is_ok(), "blank is unset");
        assert!(with("", "many").unwrap_err().contains("whole number"));
        assert!(with("many", "")
            .unwrap_err()
            .contains("CHANGE_FROM must be a whole number"));
        assert!(with("", "0").unwrap_err().contains("from 1 to"));
        assert!(with("2147483648", "")
            .unwrap_err()
            .contains("below 2147483648"));
    }

    #[test]
    fn only_the_active_node_serves_a_key_spend_policy() {
        let all = [
            ("KEEP_FROST_KEY_SPEND_TO", TO),
            ("KEEP_FROST_KEY_SPEND_MAX_SATS", "100000"),
            ("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS", "1000"),
            ("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS", "500000"),
        ];
        let (policy, window) = policy_from(&all).unwrap();
        assert!(!active_only(false, policy, window).0.refuses_everything());
        let (policy, window) = policy_from(&all).unwrap();
        assert!(active_only(true, policy, window).0.refuses_everything());
    }

    #[test]
    fn key_spend_policy_defaults_to_refusing() {
        assert!(policy_from(&[]).unwrap().0.refuses_everything());
        let blank = [
            ("KEEP_FROST_KEY_SPEND_TO", " "),
            ("KEEP_FROST_KEY_SPEND_MAX_SATS", ""),
        ];
        assert!(policy_from(&blank).unwrap().0.refuses_everything());
    }

    #[test]
    fn key_spend_policy_takes_all_four_together() {
        let all = [
            ("KEEP_FROST_KEY_SPEND_TO", &format!("{TO}, {TO}")[..]),
            ("KEEP_FROST_KEY_SPEND_MAX_SATS", "100000"),
            ("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS", "1000"),
            ("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS", "500000"),
        ];
        assert!(!policy_from(&all).unwrap().0.refuses_everything());
        for missing in 0..all.len() {
            let mut partial = all.to_vec();
            partial.remove(missing);
            let err = policy_from(&partial).unwrap_err();
            assert!(err.contains("go together"), "{err}");
        }
    }

    #[test]
    fn key_spend_policy_refuses_zero_and_bad_values() {
        let with = |key: &'static str, value: &'static str| {
            let mut vars = vec![
                ("KEEP_FROST_KEY_SPEND_TO", TO),
                ("KEEP_FROST_KEY_SPEND_MAX_SATS", "100000"),
                ("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS", "1000"),
                ("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS", "500000"),
            ];
            vars.retain(|(k, _)| *k != key);
            vars.push((key, value));
            policy_from(&vars).map(|_| ()).unwrap_err()
        };
        assert!(with("KEEP_FROST_KEY_SPEND_MAX_FEE_SATS", "0").contains("zero"));
        assert!(with("KEEP_FROST_KEY_SPEND_MAX_DAILY_SATS", "-1").contains("whole number"));
        assert!(with("KEEP_FROST_KEY_SPEND_TO", "not-an-address").contains("not an address"));
    }

    #[tokio::test]
    async fn every_response_carries_the_security_headers() {
        use axum::body::Body;
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt;

        let ui = tempdir().unwrap();
        std::fs::write(ui.path().join("index.html"), "<html></html>").unwrap();
        let authed = Router::new()
            .route("/api/shares", get(|| async { "shares" }))
            .layer(axum::middleware::from_fn_with_state(
                auth::AuthToken::new("a-token-for-the-header-test"),
                auth::require_auth,
            ));
        let app = with_security_headers(
            Router::new()
                .route("/api/health", get(|| async { "ok" }))
                .merge(authed)
                .fallback_service(
                    ServeDir::new(ui.path()).fallback(ServeFile::new(ui.path().join("index.html"))),
                ),
        );
        for (method, path, status) in [
            ("GET", "/api/health", StatusCode::OK),
            ("GET", "/", StatusCode::OK),
            ("GET", "/some/client/route", StatusCode::OK),
            ("GET", "/missing.js", StatusCode::OK),
            ("GET", "/api/shares", StatusCode::UNAUTHORIZED),
            ("DELETE", "/api/health", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "{method} {path}");
            let h = resp.headers();
            assert_eq!(
                h[header::CONTENT_SECURITY_POLICY],
                CONTENT_SECURITY_POLICY,
                "{path}"
            );
            assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
            assert_eq!(h[header::REFERRER_POLICY], "no-referrer", "{path}");
        }
    }

    #[test]
    fn each_mode_sets_the_pin_allow_list_and_the_active_relays() {
        let strings = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let frost = strings(&["wss://frost.example.com", "wss://both.example.com"]);
        let bunker_relays = strings(&["wss://both.example.com", "wss://bunker.example.com"]);
        let all = strings(&[
            "wss://frost.example.com",
            "wss://both.example.com",
            "wss://bunker.example.com",
        ]);
        let dir = tempdir().unwrap();
        let (events, _) = broadcast::channel(8);
        let api = |relays: Vec<String>, info: &BunkerInfo| {
            relay_pin_api(
                bunker::open_pin_store(dir.path(), false),
                relays,
                info,
                events.clone(),
            )
        };

        let setup = api(
            pin_relays(&frost, &bunker_relays, false),
            &BunkerInfo::setup(),
        );
        assert_eq!(*setup.relays, *all);
        assert!(setup.active_relays.is_empty());

        let failed = BunkerInfo::cosigner_failed(Some("npub1group".into()), "refused".into());
        let failed = api(pin_relays(&frost, &bunker_relays, false), &failed);
        assert_eq!(*failed.relays, *all);
        assert!(
            failed.active_relays.is_empty(),
            "nothing runs to apply a change"
        );

        let single = BunkerInfo {
            mode: "single-key".into(),
            bunker_relays: bunker_relays.clone(),
            ..BunkerInfo::setup()
        };
        let single = api(pin_relays(&frost, &bunker_relays, true), &single);
        assert_eq!(
            *single.relays, *bunker_relays,
            "a single-key bunker uses no FROST relay"
        );
        assert_eq!(*single.active_relays, *bunker_relays);

        let single_failed = BunkerInfo::cosigner_failed(None, "refused".into());
        let single_failed = api(pin_relays(&frost, &bunker_relays, true), &single_failed);
        assert_eq!(
            *single_failed.relays, *bunker_relays,
            "a failed single-key bunker's relays can still be repaired"
        );
        assert!(single_failed.active_relays.is_empty());

        let network = BunkerInfo {
            mode: "network-frost".into(),
            frost_relays: strings(&["wss://both.example.com"]),
            bunker_relays: bunker_relays.clone(),
            ..BunkerInfo::setup()
        };
        let network = api(pin_relays(&frost, &bunker_relays, false), &network);
        assert_eq!(*network.relays, *all, "a refused relay can still be reset");
        assert_eq!(*network.active_relays, *bunker_relays);
    }

    #[tokio::test]
    async fn the_relay_pin_routes_are_behind_the_token() {
        use axum::body::Body;
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt;

        let dir = tempdir().unwrap();
        let (events, _) = broadcast::channel(8);
        let state = AppState {
            keep: Arc::new(Mutex::new(unlocked_keep(dir.path()))),
            bunker: BunkerInfo::setup(),
            active_identifier: None,
            events: events.clone(),
            approvals: Arc::new(StdMutex::new(HashMap::new())),
            ws_tickets: state::TicketStore::default(),
            signing_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            signer_retired: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            signing_flag_path: dir.path().join("signing_enabled"),
            node: None,
            switching: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let pins = api::RelayPinApi::new(
            bunker::open_pin_store(dir.path(), false),
            vec!["wss://relay.example.com".into()],
            Vec::new(),
            events,
        );
        let token = "a-token-for-the-relay-pin-route-test";
        let app = authed_router(state, pins, auth::AuthToken::new(token));
        let body = r#"{"host":"relay.example.com","hash":"0202020202020202020202020202020202020202020202020202020202020202"}"#;
        for (method, path) in [
            ("GET", "/api/relay-pins"),
            ("POST", "/api/relay-pins/probe"),
            ("POST", "/api/relay-pins/replace"),
            ("POST", "/api/relay-pins/clear"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        assert!(!dir.path().join("cert-pins.json").exists());

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/relay-pins")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn configured_token_enforces_a_minimum_length_floor() {
        // Empty / whitespace-only is rejected.
        assert!(check_configured_token("").is_err());
        assert!(check_configured_token("    ").is_err());
        // Below the floor is rejected (measured after trimming, since AuthToken
        // trims the value it stores).
        assert!(check_configured_token("short").is_err());
        assert!(check_configured_token(&"a".repeat(MIN_CONFIGURED_TOKEN_CHARS - 1)).is_err());
        assert!(
            check_configured_token(&format!(
                "  {}  ",
                "a".repeat(MIN_CONFIGURED_TOKEN_CHARS - 1)
            ))
            .is_err(),
            "trimmed length below the floor must be rejected"
        );
        // At or above the floor is accepted.
        assert!(check_configured_token(&"a".repeat(MIN_CONFIGURED_TOKEN_CHARS)).is_ok());
        assert!(check_configured_token(&"a".repeat(64)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn read_secret_file_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "attacker-known-token").unwrap();
        let link = dir.path().join("auth-token");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            read_secret_file(&link.to_string_lossy()).is_err(),
            "a symlinked secret file must be refused, not followed to its target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_secret_file_reads_regular_file_trimmed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let f = dir.path().join("token");
        std::fs::write(&f, "  the-token\n").unwrap();
        // A correctly-provisioned secret file is owner-only; set it explicitly so
        // the test is independent of the runner's umask.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&f.to_string_lossy()).unwrap(), "the-token");
    }

    #[test]
    fn read_secret_file_rejects_non_regular_file() {
        // A directory (or a fifo/socket) at the path must be refused, not read:
        // besides being wrong, reading a fifo would block startup indefinitely.
        let dir = tempdir().unwrap();
        let sub = dir.path().join("not-a-file");
        std::fs::create_dir(&sub).unwrap();
        assert!(
            read_secret_file(&sub.to_string_lossy()).is_err(),
            "a non-regular file must be refused"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_secret_file_rejects_group_or_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let f = dir.path().join("token");
        std::fs::write(&f, "secret").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            read_secret_file(&f.to_string_lossy()).is_err(),
            "a group/world-writable secret file must be refused"
        );
    }

    #[test]
    fn credential_token_none_when_dir_unset_or_absent() {
        assert!(credential_token_at(None).unwrap().is_none());
        let dir = tempdir().unwrap();
        assert!(credential_token_at(Some(dir.path())).unwrap().is_none());
    }

    #[test]
    fn credential_token_reads_present_credential_trimmed() {
        let dir = tempdir().unwrap();
        let cred = dir.path().join(CREDENTIAL_NAME);
        std::fs::write(&cred, "  operator-token  ").unwrap();
        // systemd credentials are owner-only (0400); set 0600 so the read is
        // independent of the runner's umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            credential_token_at(Some(dir.path())).unwrap().as_deref(),
            Some("operator-token")
        );
    }

    #[test]
    fn credential_token_empty_fails_closed() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(CREDENTIAL_NAME), "   \n").unwrap();
        assert!(credential_token_at(Some(dir.path())).is_err());
    }

    fn unlocked_keep(dir: &std::path::Path) -> Keep {
        let mut keep = Keep::create(&dir.join("vault"), "password").unwrap();
        keep.unlock("password").unwrap();
        keep
    }

    /// The co-signer answers from the startup snapshot until the vault is
    /// shared, then from the vault itself, so a version stored later is known.
    /// A vault another task holds answers with the versions last read, the
    /// snapshot when none was read yet, so a cold node is not refused.
    #[tokio::test]
    async fn the_wallet_descriptor_source_follows_the_vault() {
        let dir = tempdir().unwrap();
        let keep = unlocked_keep(dir.path());
        let group = [2u8; 32];
        let first = keep_frost_net::test_support::bip86_wallet_version(&group, &[7u8; 32], 1);
        let second = keep_frost_net::test_support::bip86_wallet_version(&group, &[8u8; 32], 2);
        keep.store_wallet_descriptor(&first).unwrap();
        let snapshot = keep.list_all_wallet_descriptor_versions().ok();
        let externals = |v: Vec<keep_core::wallet::WalletDescriptor>| -> Vec<String> {
            v.into_iter().map(|d| d.external_descriptor).collect()
        };
        assert!(wallet_descriptor_source(None, Arc::default())(&group).is_err());

        let live = Arc::default();
        let source = wallet_descriptor_source(snapshot, Arc::clone(&live));
        assert_eq!(
            externals(source(&group).unwrap()),
            vec![first.external_descriptor.clone()]
        );
        assert!(source(&[3u8; 32]).unwrap().is_empty());

        let keep = Arc::new(Mutex::new(keep));
        live.set(keep.clone()).ok().unwrap();
        let held = keep.lock().await;
        assert_eq!(
            externals(source(&group).unwrap()),
            vec![first.external_descriptor.clone()],
            "a cold source answers a held vault from the snapshot"
        );
        held.store_wallet_descriptor(&second).unwrap();
        drop(held);
        let both = vec![
            first.external_descriptor.clone(),
            second.external_descriptor.clone(),
        ];
        assert_eq!(externals(source(&group).unwrap()), both);
        let held = keep.lock().await;
        assert_eq!(
            externals(source(&group).unwrap()),
            both,
            "a held vault answers with the versions last read"
        );
        drop(held);
    }

    #[test]
    fn cluster_node_without_shared_key_fails_closed() {
        // Joins a cluster but has no shared key: must refuse rather than create a random-key vault.
        assert!(check_cluster_vault_key(false, true).is_err());
    }

    #[test]
    fn cluster_node_with_shared_key_is_ok() {
        assert!(check_cluster_vault_key(true, true).is_ok());
    }

    #[test]
    fn standalone_node_needs_no_shared_key() {
        // Not joining a cluster: a per-node random key is fine, with or without a shared key.
        assert!(check_cluster_vault_key(false, false).is_ok());
        assert!(check_cluster_vault_key(true, false).is_ok());
    }

    #[test]
    fn resolve_no_shares_is_setup() {
        let dir = tempdir().unwrap();
        let keep = unlocked_keep(dir.path());
        assert!(resolve_group(&keep, None).unwrap().is_none());
    }

    #[test]
    fn resolve_single_group() {
        let dir = tempdir().unwrap();
        let mut keep = unlocked_keep(dir.path());
        let g = *keep
            .frost_generate(2, 3, "g", keep_core::frost::WalletChaincode::Random)
            .unwrap()[0]
            .group_pubkey();
        assert_eq!(resolve_group(&keep, None).unwrap().unwrap().0, g);
    }

    #[test]
    fn resolve_multiple_defaults_and_persists() {
        let dir = tempdir().unwrap();
        let mut keep = unlocked_keep(dir.path());
        keep.frost_generate(2, 3, "a", keep_core::frost::WalletChaincode::Random)
            .unwrap();
        keep.frost_generate(2, 3, "b", keep_core::frost::WalletChaincode::Random)
            .unwrap();
        // Must not error on ambiguity: pick a default and persist it.
        let (bytes, _) = resolve_group(&keep, None).unwrap().unwrap();
        assert_eq!(
            keep.get_active_share_key().as_deref(),
            Some(hex::encode(bytes).as_str())
        );
    }

    #[test]
    fn resolve_honors_active_selection() {
        let dir = tempdir().unwrap();
        let mut keep = unlocked_keep(dir.path());
        let a = *keep
            .frost_generate(2, 3, "a", keep_core::frost::WalletChaincode::Random)
            .unwrap()[0]
            .group_pubkey();
        let b = *keep
            .frost_generate(2, 3, "b", keep_core::frost::WalletChaincode::Random)
            .unwrap()[0]
            .group_pubkey();
        let default = resolve_group(&keep, None).unwrap().unwrap().0;
        let other = if default == a { b } else { a };
        keep.set_active_share_key(Some(&hex::encode(other)))
            .unwrap();
        assert_eq!(resolve_group(&keep, None).unwrap().unwrap().0, other);
    }

    #[test]
    fn resolve_explicit_override_wins() {
        let dir = tempdir().unwrap();
        let mut keep = unlocked_keep(dir.path());
        let a = *keep
            .frost_generate(2, 3, "a", keep_core::frost::WalletChaincode::Random)
            .unwrap()[0]
            .group_pubkey();
        let npub = keep_core::keys::bytes_to_npub(&a);
        assert_eq!(resolve_group(&keep, Some(&npub)).unwrap().unwrap().0, a);
    }

    #[test]
    fn parse_shared_data_key_valid() {
        let hex_key = hex::encode([7u8; 32]);
        let key = parse_shared_data_key(&hex_key).unwrap();
        assert_eq!(*key, [7u8; 32]);
    }

    #[test]
    fn parse_shared_data_key_bad_hex() {
        assert!(parse_shared_data_key("zz").is_err());
    }

    #[test]
    fn parse_shared_data_key_wrong_length() {
        assert!(parse_shared_data_key(&hex::encode([1u8; 31])).is_err());
        assert!(parse_shared_data_key(&hex::encode([1u8; 33])).is_err());
    }

    #[test]
    fn parse_shared_data_key_all_zero() {
        assert!(parse_shared_data_key(&hex::encode([0u8; 32])).is_err());
    }
}
