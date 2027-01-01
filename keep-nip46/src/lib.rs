// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

pub mod audit;
pub mod bunker;
pub mod client;
pub mod error;
pub mod frost_signer;
pub mod handler;
#[cfg(unix)]
pub mod local_server;
pub mod permissions;
pub mod rate_limit;
mod replay;
mod scheduler;
pub mod server;
pub mod types;

pub use audit::{AuditAction, AuditEntry, AuditLog};
pub use bunker::{
    generate_bunker_url, parse_bunker_url, parse_nostrconnect_uri, replace_bunker_secret,
    NostrConnectRequest,
};
pub use client::{
    contains_control_chars, validate_metadata_field, DeviceInfo, DeviceKind, Nip46Client,
    RegisterWalletResponse, GET_DEVICE_INFO_TIMEOUT, MAX_CAPABILITIES, MAX_CAPABILITY_LEN,
    MAX_DESCRIPTOR_LEN, MAX_DEVICE_INFO_JSON_LEN, MAX_DEVICE_KIND_LEN, MAX_FIRMWARE_VERSION_LEN,
    MAX_WALLET_NAME_LEN,
};
pub use error::Result;
pub use frost_signer::{FrostSigner, NetworkFrostSigner};
pub use handler::{nostrconnect_requested_grant, SignerHandler};
#[cfg(unix)]
pub use local_server::{LocalServer, LocalServerConfig};
pub use permissions::{
    AppPermission, ApprovalDecision, Permission, PermissionDuration, PermissionManager,
};
pub use rate_limit::{RateLimitConfig, RateLimiter};
pub use server::{
    BunkerUrlRenewed, JoinedRelays, PreGrantedApp, Rejoined, Server, ServerConfig, ServerRelays,
};
pub use types::{
    ApprovalRequest, ClientListing, LogEvent, PairingCommit, ServerCallbacks, NIP98_HTTP_AUTH,
};
