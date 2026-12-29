// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "keep")]
#[command(about = "Sovereign key management for Nostr and Bitcoin")]
#[command(version)]
pub(crate) struct Cli {
    #[arg(short, long, global = true)]
    pub path: Option<PathBuf>,

    #[arg(long, global = true)]
    pub hidden: bool,

    #[arg(
        long,
        global = true,
        help = "Disable memory locking (accepts degraded security)"
    )]
    pub no_mlock: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Create a new encrypted vault at the given path
    Init {
        #[arg(long, default_value = "100")]
        size: u64,
    },
    /// Generate a new Nostr keypair and store it in the vault
    Generate {
        #[arg(short, long, default_value = "default")]
        name: String,
        #[arg(
            long,
            help = "Allow generating a second key under an existing name. Default refuses so name-based operations stay unambiguous."
        )]
        force: bool,
    },
    /// Import an existing Nostr nsec into the vault
    Import {
        #[arg(short, long, default_value = "imported")]
        name: String,
        #[arg(
            long,
            help = "Allow importing under an existing name. Default refuses so name-based operations stay unambiguous."
        )]
        force: bool,
    },
    /// List keys stored in the vault
    List,
    /// Print a raw nsec for the named key. Interactive-only by design:
    /// refuses unless stdin and stderr are both a TTY and no automation env
    /// vars (KEEP_YES / KEEP_PASSWORD) are set (see #467 for policy rationale).
    Export {
        #[arg(short, long)]
        name: String,
    },
    /// Remove a key from the vault
    Delete {
        #[arg(short, long)]
        name: String,
    },
    /// Change the vault unlock password
    RotatePassword,
    /// Rotate the vault data-encryption key (re-encrypts every secret)
    RotateDataKey,
    /// Store, reveal, list, and remove arbitrary secrets (passwords, API
    /// tokens, notes) in the vault
    Secret {
        #[command(subcommand)]
        command: SecretCommands,
    },
    /// Start the NIP-46 bunker (and optional FROST network co-signer)
    Serve {
        #[arg(short, long)]
        relay: Option<String>,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        frost_group: Option<String>,
        #[arg(long)]
        frost_relay: Option<String>,
    },
    /// Inspect, verify, export, or prune the audit log
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },
    /// FROST threshold-signature operations (generate, sign, network coordination)
    Frost {
        #[command(subcommand)]
        command: FrostCommands,
    },
    /// Bitcoin address derivation, descriptor management, and PSBT signing
    Bitcoin {
        #[command(subcommand)]
        command: BitcoinCommands,
    },
    /// AWS Nitro Enclave operations (attest, generate, sign)
    Enclave {
        #[command(subcommand)]
        command: EnclaveCommands,
    },
    /// NIP-46 bunker app management: pre-grant, list, and revoke client permissions
    Nip46 {
        #[command(subcommand)]
        command: Nip46Commands,
    },
    /// Agent integrations (MCP server, etc.)
    Agent {
        #[command(subcommand)]
        command: AgentCommands,
    },
    /// The agent gateway: a daemon holding the vault that agents use through
    /// scoped tokens, and the owner's commands to manage it
    #[cfg(target_os = "linux")]
    Gateway {
        #[command(subcommand)]
        command: GatewayCommands,
    },
    /// FROST wallet descriptors, proposals, and PSBT spend coordination
    Wallet {
        #[command(subcommand)]
        command: WalletCommands,
    },
    /// Act as a Bitcoin Knots or Core external signer (`-signer=`) for a FROST
    /// group's stored wallet. Every signature needs co-signers on the relay,
    /// whose key-spend policy or approver decides what is spent: nothing is
    /// confirmed here, as the node runs this without a terminal.
    Signer(Box<SignerArgs>),
    /// Inspect or initialize the keep CLI config file
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// Inspect or apply on-disk schema migrations
    Migrate {
        #[command(subcommand)]
        command: Option<MigrateCommands>,
    },
    /// Write a passphrase-encrypted backup of the vault to a file
    Backup {
        #[arg(short, long, help = "Output file path")]
        output: Option<PathBuf>,
    },
    /// Restore a backup file into a NEW vault at --target
    Restore {
        #[arg(help = "Backup file to restore from")]
        file: PathBuf,
        #[arg(
            long,
            help = "Target vault path. Required; no default to avoid restoring over the active ~/.keep vault."
        )]
        target: PathBuf,
    },
    /// Sign a file with a FROST-Ed25519 threshold group (minisign .sig)
    Sign {
        #[arg(help = "File to sign")]
        file: PathBuf,
        #[arg(short, long, help = "FROST-Ed25519 group npub or hex")]
        group: String,
        #[arg(short, long, help = "Output signature path (default: <file>.minisig)")]
        output: Option<PathBuf>,
        #[arg(short = 'c', long, help = "Untrusted comment line")]
        comment: Option<String>,
        #[arg(
            short = 't',
            long,
            help = "Trusted comment line (bound into the signature)"
        )]
        trusted_comment: Option<String>,
    },
    /// Verify a minisign detached signature over a file
    Verify {
        #[arg(help = "File that was signed")]
        file: PathBuf,
        #[arg(help = "Detached signature file (.minisig)")]
        sig: PathBuf,
        #[arg(
            short,
            long,
            help = "FROST-Ed25519 group npub/hex, or path to a minisign public key file"
        )]
        group: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum MigrateCommands {
    Status,
}

/// Where the gateway's agent socket is by default.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_AGENT_SOCKET: &str = "/run/keep-gateway/agent.sock";

/// Where the gateway's admin socket is by default.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_ADMIN_SOCKET: &str = "/run/keep-gateway-admin/admin.sock";

/// The user the gateway runs as by default: its own, shared with no other
/// keep service.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_GATEWAY_USER: &str = "keep-gateway";

/// Where the gateway listens for its relay helper.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_RELAY_SOCKET: &str = "/run/keep-gateway-relay/relay.sock";

/// The relay helper's user.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_RELAY_USER: &str = "keep-gateway-relay";

/// Where systemd listens for the gateway's connections to inject workers.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_INJECT_SOCKET: &str = "/run/keep-gateway-inject/worker.sock";

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub(crate) enum GatewayCommands {
    /// Run the gateway: unlock the vault and serve agents until stopped.
    /// Runs as its own user, never root; each socket's directory must already
    /// exist, be owned by that user and be closed to others.
    Serve {
        #[arg(long, default_value = DEFAULT_AGENT_SOCKET)]
        agent_socket: PathBuf,
        #[arg(long, default_value = DEFAULT_ADMIN_SOCKET)]
        admin_socket: PathBuf,
        /// The one non-root uid allowed to manage the gateway. No credential
        /// may be bound to it.
        #[arg(long)]
        admin_uid: Option<u32>,
        /// What all agents together may take out of one key's wallet in any
        /// 24 hours, fees included. 0 (the default) refuses every spend.
        #[arg(long, default_value_t = 0)]
        wallet_budget_sats: u64,
        /// A relay approvals travel through (repeatable). Approvals need the
        /// channel-key credential and the relay helper.
        #[arg(long = "approval-relay")]
        approval_relays: Vec<String>,
        /// How long an approver has to decide, 30 to 120 seconds
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(30..=120))]
        approval_deadline: u64,
        /// Where the relay helper connects
        #[arg(long, default_value = DEFAULT_RELAY_SOCKET)]
        relay_socket: PathBuf,
        /// The relay helper's user, by name or uid; no one else may use the
        /// relay socket
        #[arg(long, default_value = DEFAULT_RELAY_USER)]
        relay_user: String,
        /// Serve http_request, reaching inject workers through this socket,
        /// which systemd listens on (its directory and the socket must be
        /// root's). Without it, http_request is unavailable
        #[arg(long, num_args = 0..=1, default_missing_value = DEFAULT_INJECT_SOCKET)]
        inject_socket: Option<PathBuf>,
    },
    /// Run one inject worker: send the one request the gateway writes on
    /// standard input and write the response to standard output. Started by
    /// systemd for each connection, as its own user; never root, never with
    /// the vault
    InjectWorker {},
    /// Run the relay helper: carry the gateway's approval messages to and
    /// from the relays. Runs as its own user with network access, never root,
    /// and holds no key.
    Relay {
        #[arg(long, default_value = DEFAULT_RELAY_SOCKET)]
        relay_socket: PathBuf,
        /// The user the gateway runs as, by name or uid. The relay socket, and
        /// the directory it is in, must be that user's.
        #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
        gateway_user: String,
    },
    /// The channel key the gateway seals approval messages with
    ChannelKey {
        #[command(subcommand)]
        command: ChannelKeyCommands,
    },
    /// The approver devices that approve agent requests and management
    Approver {
        #[command(subcommand)]
        command: ApproverCommands,
    },
    /// Show the running gateway's state
    Status {
        #[command(flatten)]
        target: AdminTarget,
    },
    /// List agent credentials (never their tokens)
    List {
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Issue an agent credential. The token is shown once.
    Issue(Box<IssueArgs>),
    /// Revoke an agent credential for good
    Revoke {
        id: String,
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Delete an agent credential and its spend ledger
    Delete {
        id: String,
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Freeze one agent credential, or every one with --all
    Freeze {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Unfreeze one agent credential, or lift the freeze on all with --all
    Unfreeze {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Show the latest audit log entries
    Audit {
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[command(flatten)]
        target: AdminTarget,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub(crate) enum ChannelKeyCommands {
    /// Generate a channel key and write it, as 64 hex digits, to a pipe
    /// only, for `systemd-creds encrypt --name=channel-key`. The public key
    /// goes to stderr.
    New,
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub(crate) enum ApproverCommands {
    /// Pair a phone: show a pairing code, then the phone's fingerprint to
    /// compare. Root pairs the first device; a later one also needs an
    /// existing device's approval.
    Pair {
        /// The device's label
        #[arg(long)]
        label: String,
        /// A copy of Google's attestation status list
        /// (https://android.googleapis.com/attestation/status), read instead
        /// of fetching it, for a host that cannot reach Google
        #[arg(long, value_name = "FILE")]
        attestation_status: Option<std::path::PathBuf>,
        #[command(flatten)]
        target: AdminTarget,
    },
    /// List the approver devices
    List {
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Remove an approver device, by its transport key; an approver device
    /// must approve
    Remove {
        transport: String,
        #[command(flatten)]
        target: AdminTarget,
    },
    /// Remove every approver device (root only), for a lost phone or a new
    /// channel key. With --offline, while the gateway is stopped, on the vault
    /// directly.
    Reset {
        #[arg(long)]
        offline: bool,
        #[command(flatten)]
        target: AdminTarget,
    },
}

/// What `keep gateway issue` is given.
#[cfg(target_os = "linux")]
#[derive(Args)]
pub(crate) struct IssueArgs {
    #[command(flatten)]
    pub(crate) target: AdminTarget,
    /// The owner's label for the agent
    #[arg(long)]
    pub(crate) name: String,
    /// The uid the agent runs as; the token is refused from any other
    #[arg(long)]
    pub(crate) uid: u32,
    /// A vault key the agent may use, as hex or npub (repeatable). Needed by
    /// every operation but http_request and ssh_sign
    #[arg(long = "key")]
    pub(crate) keys: Vec<String>,
    /// An operation the agent may request (repeatable): get_public_key,
    /// sign_nostr_event, get_bitcoin_address, sign_psbt, http_request,
    /// ssh_sign
    #[arg(long = "op", required = true)]
    pub(crate) operations: Vec<String>,
    /// A JSON file listing the vault secrets the agent may use and where each
    /// may be sent (see the agent gateway's secrets in docs/USAGE.md). A
    /// secret is given by its id or as {"name": "..."}
    #[arg(long)]
    pub(crate) secrets_file: Option<PathBuf>,
    /// A Nostr event kind the agent may sign (repeatable)
    #[arg(long = "kind")]
    pub(crate) kinds: Vec<u16>,
    /// Bitcoin network for the Bitcoin operations
    #[arg(long)]
    pub(crate) network: Option<String>,
    /// Most one PSBT may take out of the wallet, fee included
    #[arg(long)]
    pub(crate) per_psbt_sats: Option<u64>,
    /// Most the agent may take out of the wallet in any 24 hours
    #[arg(long)]
    pub(crate) window_sats: Option<u64>,
    /// Spends past this within 24 hours need an approval
    #[arg(long)]
    pub(crate) approval_above_sats: Option<u64>,
    /// An address the agent's PSBTs may pay (repeatable); without any,
    /// every address may be paid
    #[arg(long = "allow-address")]
    pub(crate) allow_addresses: Vec<String>,
    /// Requests the agent may make per minute
    #[arg(long, default_value_t = keep_agent::policy::RequestLimits::default().per_minute)]
    pub(crate) per_minute: u32,
    /// Requests the agent may make per hour
    #[arg(long, default_value_t = keep_agent::policy::RequestLimits::default().per_hour)]
    pub(crate) per_hour: u32,
    /// Requests the agent may make per day
    #[arg(long, default_value_t = keep_agent::policy::RequestLimits::default().per_day)]
    pub(crate) per_day: u32,
    /// Days until the credential expires
    #[arg(long, default_value_t = keep_agent::gateway::daemon::state::DEFAULT_TTL_SECS / 86_400)]
    pub(crate) ttl_days: u64,
    /// Write the token to this new file (mode 0600) instead of stdout
    #[arg(long)]
    pub(crate) token_out: Option<PathBuf>,
}

/// Which gateway an admin command talks to.
#[cfg(target_os = "linux")]
#[derive(Args)]
pub(crate) struct AdminTarget {
    #[arg(long, default_value = DEFAULT_ADMIN_SOCKET)]
    pub admin_socket: PathBuf,
    /// The user the gateway runs as, by name or uid. The admin socket, and the
    /// directory it is in, must be that user's, or nothing is sent.
    #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
    pub gateway_user: String,
}

#[derive(Subcommand)]
pub(crate) enum AgentCommands {
    Mcp {
        #[arg(short, long)]
        key: String,
        /// Bitcoin network for get_bitcoin_address and sign_bitcoin_psbt. Without it the
        /// session has no Bitcoin tools.
        #[arg(long)]
        network: Option<String>,
        /// Most one signed PSBT may take out of the wallet: every output except
        /// recognized change, plus the fee. Enables sign_bitcoin_psbt; requires
        /// --network.
        #[arg(long)]
        max_amount_sats: Option<u64>,
        /// An address a signed PSBT may pay (repeatable). Every output that is not the
        /// wallet's change must pay one. Requires --max-amount-sats.
        #[arg(long = "allow-address")]
        allow_address: Vec<String>,
    },
    /// Connect an MCP client to the agent gateway: speaks MCP on stdio and
    /// passes each request to the gateway with the agent's token. Needs no
    /// vault and no password, and refuses to run with KEEP_PASSWORD set.
    #[cfg(target_os = "linux")]
    Connect {
        /// The file holding the agent's token, owned by the user running
        /// the bridge and readable by it alone (chmod 600). The token is
        /// never taken from an argument or the environment.
        #[arg(long)]
        token_file: PathBuf,
        /// The gateway's agent socket.
        #[arg(long, default_value = DEFAULT_AGENT_SOCKET)]
        socket: PathBuf,
        /// The user the gateway runs as, by name or uid. The token is sent
        /// only to a socket that user serves, from a directory only it can
        /// write.
        #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
        gateway_user: String,
    },
    /// Serve an SSH agent whose keys stay in the gateway: SSH clients and
    /// git use the SSH keys the agent's credential is granted through it,
    /// with SSH_AUTH_SOCK set to the socket. Runs as the agent's user, needs
    /// no vault and no password, and refuses to run with KEEP_PASSWORD set.
    #[cfg(target_os = "linux")]
    SshAgent {
        /// The file holding the agent's token, owned by the user running
        /// the agent and readable by it alone (chmod 600).
        #[arg(long)]
        token_file: PathBuf,
        /// Where to serve the SSH agent: a path in a directory the agent's
        /// user owns and no one else can enter (mkdir -m 700).
        #[arg(long)]
        listen: PathBuf,
        /// The gateway's agent socket.
        #[arg(long, default_value = DEFAULT_AGENT_SOCKET)]
        socket: PathBuf,
        /// The user the gateway runs as, by name or uid.
        #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
        gateway_user: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum Nip46Commands {
    /// List persisted NIP-46 client app permission grants
    Apps,
    /// Pre-grant a NIP-46 client app a set of permissions.
    ///
    /// Granted apps are stored in the global RelayConfig and loaded into the
    /// PermissionManager when `keep serve` starts. This is the headless
    /// alternative to approving via the desktop's interactive prompt.
    Grant {
        #[arg(help = "Client app's nostr pubkey (hex or npub)")]
        pubkey: String,
        #[arg(long, default_value = "unnamed", help = "Display name for the app")]
        name: String,
        #[arg(
            long,
            help = "Comma-separated permission names: get_public_key, sign_event, nip04_encrypt, nip04_decrypt, nip44_encrypt, nip44_decrypt. Pass 'all' to grant everything.",
            default_value = "get_public_key,sign_event"
        )]
        permissions: String,
        #[arg(
            long,
            help = "Comma-separated event kinds that skip per-event approval (e.g. '1,7,22242')",
            default_value = ""
        )]
        auto_approve_kinds: String,
        #[arg(
            long,
            help = "Grant duration: 'session' (until restart), 'forever', or a number of seconds (e.g. '3600').",
            default_value = "forever"
        )]
        duration: String,
    },
    /// Revoke a NIP-46 client app's permissions
    Revoke {
        #[arg(help = "Client app's nostr pubkey (hex or npub)")]
        pubkey: String,
    },
    /// Set the global list of event kinds auto-approved for every client.
    ///
    /// Independent of a grant's per-app `auto_approve_kinds`. Applies when
    /// serving with an interactive approval prompt; headless serving
    /// auto-approves every request regardless. Pass no kinds to clear.
    AutoApprove {
        #[arg(
            long,
            help = "Comma-separated event kinds to auto-approve (e.g. '1,7'). Empty clears the list.",
            default_value = ""
        )]
        kinds: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum AuditCommands {
    List {
        #[arg(short, long, help = "Number of entries to show")]
        limit: Option<usize>,
    },
    Export {
        #[arg(short, long, help = "Output file path")]
        output: Option<String>,
    },
    Verify,
    /// Acknowledge the audit warnings the vault reports on unlock, once
    /// investigated; the acknowledgement is itself audited.
    Acknowledge,
    Retention {
        #[arg(long, help = "Maximum entries to keep")]
        max_entries: Option<usize>,
        #[arg(long, help = "Maximum age in days")]
        max_days: Option<u32>,
        #[arg(long, help = "Apply retention policy now")]
        apply: bool,
    },
    Stats,
}

#[derive(Subcommand)]
pub(crate) enum ConfigCommands {
    Show,
    Path,
    Init,
}

#[derive(Clone, Debug, ValueEnum)]
pub(crate) enum ExportFormat {
    Json,
    Bech32,
}

#[derive(Subcommand)]
pub(crate) enum SecretCommands {
    /// Store a secret. Its value is read from a hidden TTY prompt or piped
    /// stdin, NEVER a command-line argument (which would leak to shell history
    /// and the process list).
    Add {
        /// Human-readable title for the secret (e.g. "GitHub login").
        #[arg(short, long)]
        name: String,
        /// Category of secret.
        #[arg(short, long, value_enum, default_value = "generic")]
        kind: SecretKindArg,
        /// Seal the value behind a t-of-n OPRF quorum: it can then be revealed
        /// ONLY by assembling the quorum, not from this device alone. Requires
        /// the OPRF connection options (at least --group and --share-file).
        #[arg(long)]
        threshold: bool,
        /// OPRF key epoch for a `--threshold` secret (its rotation counter).
        #[arg(long, default_value = "1")]
        epoch: u32,
        #[command(flatten)]
        oprf: OprfSecretArgs,
    },
    /// Reveal a stored secret's value. Interactive-only (TTY-gated), like
    /// `keep export`. For a threshold-sealed secret, pass the OPRF connection
    /// options so the value can be unsealed via the quorum.
    Get {
        /// Secret name, or its hex id (from `list`) to disambiguate duplicates.
        name: String,
        #[command(flatten)]
        oprf: OprfSecretArgs,
    },
    /// List stored secrets (name, kind, id) — never the values.
    List,
    /// Generate an Ed25519 SSH key inside keep and print its public key, as
    /// authorized_keys takes it. The private key never leaves the vault: an
    /// agent uses it through the gateway, with `keep agent ssh-agent`.
    SshKeygen {
        /// Human-readable title for the key (e.g. "deploy key").
        #[arg(short, long)]
        name: String,
    },
    /// Print an SSH key's public key, as authorized_keys takes it.
    SshPubkey {
        /// The key's name, or its hex id (from `list`) to disambiguate duplicates.
        name: String,
    },
    /// Remove a secret by name or hex id.
    Rm {
        /// Secret name, or its hex id (from `list`) to disambiguate duplicates.
        name: String,
    },
}

/// OPRF quorum connection options for threshold-sealed secrets, shared by
/// `secret add --threshold` and `secret get`. All optional at the parser level;
/// the handler enforces what a threshold operation actually needs (group +
/// share-file) and leaves plain secrets untouched when none are given.
#[derive(clap::Args)]
pub(crate) struct OprfSecretArgs {
    /// FROST group npub whose quorum gates the secret.
    #[arg(long)]
    pub group: Option<String>,
    /// Coordination relay URL (defaults to the configured relay).
    #[arg(long)]
    pub relay: Option<String>,
    /// Local FROST share index to use.
    #[arg(long)]
    pub share: Option<u16>,
    /// Path to this box's 64-byte OPRF key share (TPM-unsealed at boot).
    #[arg(long)]
    pub share_file: Option<PathBuf>,
    /// Attest to holders via the TPM at this TCTI (e.g. device:/dev/tpmrm0).
    #[arg(long)]
    pub tpm_tcti: Option<String>,
}

impl OprfSecretArgs {
    /// Whether any OPRF connection option was supplied. Used to fail closed when
    /// these are given to `secret add` WITHOUT `--threshold`, so a forgotten
    /// `--threshold` cannot silently store a plaintext secret the operator
    /// believes is quorum-gated.
    pub fn any_present(&self) -> bool {
        self.group.is_some()
            || self.relay.is_some()
            || self.share.is_some()
            || self.share_file.is_some()
            || self.tpm_tcti.is_some()
    }
}

/// CLI mirror of [`keep_core::secret::SecretKind`].
#[derive(Copy, Clone, Debug, ValueEnum)]
pub(crate) enum SecretKindArg {
    Password,
    ApiToken,
    Note,
    Generic,
}

impl From<SecretKindArg> for keep_core::secret::SecretKind {
    fn from(k: SecretKindArg) -> Self {
        match k {
            SecretKindArg::Password => Self::Password,
            SecretKindArg::ApiToken => Self::ApiToken,
            SecretKindArg::Note => Self::Note,
            SecretKindArg::Generic => Self::Generic,
        }
    }
}

/// The step of a delayed, cancelable duress-freeze clear (see `DuressClear`).
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum DuressClearAction {
    /// Start the delay window; the box stays frozen.
    Initiate,
    /// Abort a pending clear during the window.
    Cancel,
    /// Lift the freeze once the delay has elapsed.
    Execute,
}

#[derive(Args)]
pub(crate) struct SignerArgs {
    #[arg(short, long, help = "FROST group npub or hex")]
    pub(crate) group: String,
    #[arg(short, long)]
    pub(crate) relay: Option<String>,
    /// The share to sign with (default: the first one held)
    #[arg(long)]
    pub(crate) share: Option<u16>,
    /// A file holding the vault password, readable by its owner alone. Without
    /// it the password comes from KEEP_PASSWORD, which every notify script the
    /// node runs inherits.
    #[arg(long, value_name = "PATH")]
    pub(crate) password_file: Option<PathBuf>,
    /// Seconds to wait for co-signers that support key-path spends. The node
    /// holds its wallet lock while it waits, so other calls on that wallet
    /// wait too.
    #[arg(long, default_value = "60", value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub(crate) timeout: u64,
    /// Sign with a test-network descriptor. The group's outputs are the same
    /// scripts on mainnet, so the signatures spend them there too.
    #[arg(long)]
    pub(crate) any_network: bool,
    /// Set by the node: the signer it chose
    #[arg(long)]
    pub(crate) fingerprint: Option<String>,
    /// Set by the node: its chain (main, test, testnet4, signet, regtest)
    #[arg(long)]
    pub(crate) chain: Option<String>,
    /// Set by the node: read `signtx <base64 PSBT>` from standard input
    #[arg(long)]
    pub(crate) stdin: bool,
    #[command(subcommand)]
    pub(crate) command: Option<SignerCommands>,
}

#[derive(Subcommand)]
pub(crate) enum SignerCommands {
    /// List this group as a signer
    Enumerate,
    /// Print the group's stored receive and change descriptors
    Getdescriptors {
        #[arg(long, default_value_t = 0)]
        account: u32,
    },
    /// Refused: there is no display to show an address on
    Displayaddress {
        #[arg(long)]
        desc: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum WalletCommands {
    /// List stored wallet descriptors
    List,
    /// Show descriptor for a specific FROST group
    Show {
        #[arg(short, long)]
        group: String,
    },
    /// Export descriptor in various formats
    Export {
        #[arg(short, long)]
        group: String,
        #[arg(long, default_value = "plain")]
        format: WalletExportFormat,
    },
    /// Create a simple descriptor from a FROST group (no recovery tiers)
    Descriptor {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(
            long,
            help = "Bitcoin network: mainnet, testnet, signet, regtest. Required; no default to prevent silent testnet outputs."
        )]
        network: String,
        #[arg(
            long,
            help = "Allow a descriptor whose external (receive) and internal (change) outputs are the same address. keep's FROST descriptors derive distinct receive (/0/*) and change (/1/*) addresses, so they do not need this."
        )]
        allow_address_reuse: bool,
        #[arg(
            long,
            help = "Derive the wallet of a group created with --legacy-chaincode from its public key, for a vault that holds none of the group's shares. Refused for a group whose stored shares carry their own chaincode."
        )]
        legacy_chaincode: bool,
    },
    /// Delete a stored wallet descriptor
    Delete {
        #[arg(short, long)]
        group: String,
    },
    /// Announce recovery xpubs to FROST group peers
    AnnounceKeys {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(short, long, help = "Nostr relay URL")]
        relay: Option<String>,
        #[arg(long, help = "Share index to use")]
        share: Option<u16>,
        #[arg(
            long,
            help = "Recovery xpub: 'xpub.../fingerprint' or 'xpub.../fingerprint/label'",
            required = true
        )]
        xpub: Vec<String>,
    },
    /// Register a stored wallet descriptor on a NIP-46 hardware signer
    Register {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(
            short,
            long,
            help = "NIP-46 bunker URI (bunker://<pubkey>?relay=...&secret=...)"
        )]
        device: String,
        #[arg(long, help = "Wallet display name sent to the signer")]
        name: Option<String>,
        #[arg(long, help = "Print the registration token (HMAC) to the terminal")]
        show_token: bool,
        #[arg(long, help = "Device kind label (e.g. Coldcard, Ledger, BitBox02)")]
        kind: Option<String>,
        #[arg(long, help = "BIP32 master key fingerprint, 8 hex chars")]
        fingerprint: Option<String>,
        #[arg(long, help = "Firmware version string reported by the signer")]
        firmware_version: Option<String>,
    },
    /// List hardware signers that have registered a stored wallet
    Registrations {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(long, help = "Print the registration tokens (HMACs) to the terminal")]
        show_token: bool,
    },
    /// Propose a wallet descriptor via Nostr descriptor coordination
    Propose {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(
            long,
            help = "Bitcoin network: mainnet, testnet, signet, regtest. Required; no default to prevent silent signet proposals."
        )]
        network: String,
        #[arg(short, long, help = "Nostr relay URL")]
        relay: Option<String>,
        #[arg(long, help = "Share index to use")]
        share: Option<u16>,
        #[arg(
            long,
            help = "Recovery tier, e.g. '2of3@6mo' (threshold-of-keys@timelock). Timelock units: mo/month/months or y/year/years; case-insensitive. Repeat for multiple tiers.",
            required = true
        )]
        recovery: Vec<String>,
        #[arg(long, help = "Session timeout in seconds (max 86400)")]
        timeout: Option<u64>,
        /// Required when a finalized descriptor already exists for this
        /// group. Refuses unless paired with --replacing-version <N>
        /// matching the stored version. Without this, the propose would
        /// silently overwrite the stored descriptor and break wallet
        /// address generation. See #426 for the policy rationale.
        #[arg(long, requires = "replacing_version")]
        force: bool,
        /// The version number of the existing descriptor this propose
        /// intends to replace. Must match what `wallet show` reports for
        /// the group. Belt-and-suspenders against muscle-memory --force.
        #[arg(long, requires = "force")]
        replacing_version: Option<u32>,
    },
    /// Sign a PSBT's inputs that spend this FROST group's own taproot outputs
    /// (key path), with co-signers over a relay or, with --local, with threshold
    /// shares held in this vault. Needs the group's stored wallet descriptor.
    Sign {
        #[arg(short, long)]
        group: String,
        /// Base64 PSBT file
        #[arg(long)]
        psbt: String,
        /// Write the signed PSBT here instead of stdout
        #[arg(short, long)]
        output: Option<String>,
        /// Sign with threshold shares held in this vault instead of co-signers
        #[arg(long)]
        local: bool,
        /// The share to sign with in a network round (default: the first one held)
        #[arg(long)]
        share: Option<u16>,
        #[arg(short, long)]
        relay: Option<String>,
        /// Seconds to wait for co-signers that support key-path spends
        #[arg(long, default_value = "60", value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout: u64,
        /// Sign with a test-network descriptor. The group's outputs are the same
        /// scripts on mainnet, so the signatures spend them there too.
        #[arg(long)]
        any_network: bool,
        /// Sign without asking for confirmation. KEEP_YES does not skip this prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Sign a message for one of the group's addresses with a BIP-322 simple
    /// signature, which Bitcoin Knots `verifymessage` checks, using
    /// threshold shares held in this vault. It is printed as base64 with no
    /// variant prefix.
    SignMessage {
        #[arg(short, long)]
        group: String,
        /// One of the group's addresses: a version's single output, or among
        /// the first 1000 receive or change addresses of its wallet
        #[arg(long)]
        address: String,
        /// The message, signed as these exact bytes
        #[arg(short, long)]
        message: String,
        /// Sign without asking for confirmation. KEEP_YES does not skip this prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Propose a recovery-tier (scriptpath) spend via WDC PSBT coordination
    Spend {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(long, help = "Recovery tier index (0 = first recovery tier)")]
        recovery_tier: u32,
        #[arg(
            long,
            help = "Path to an unsigned PSBT file (binary or base64) describing the recovery spend"
        )]
        psbt_file: PathBuf,
        #[arg(long, help = "Fee in sats (for display)", default_value = "0")]
        fee: u64,
        #[arg(
            long,
            help = "Required number of partial signatures",
            default_value = "1"
        )]
        threshold: u32,
        #[arg(
            long,
            help = "Expected signer FROST share index (repeatable)",
            default_values_t = Vec::<u16>::new(),
        )]
        signer_share: Vec<u16>,
        #[arg(
            long,
            help = "Expected signer xpub fingerprint, 8 hex chars (repeatable)",
            default_values_t = Vec::<String>::new(),
        )]
        signer_fingerprint: Vec<String>,
        #[arg(long, help = "Share index to use for signing")]
        share: Option<u16>,
        #[arg(short, long, help = "Nostr relay URL")]
        relay: Option<String>,
        #[arg(long, help = "Session timeout in seconds (max 86400)")]
        timeout: Option<u64>,
    },
    /// Approve a pending recovery-tier PSBT proposal as an external signer
    /// holder (responder side). Resolves the locally-held NIP-46 signer for
    /// the matching xpub fingerprint, signs the tap script, merges the sig,
    /// and contributes it back to the initiator.
    ApprovePsbt {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(
            long,
            help = "PSBT session id to approve (hex, 64 chars).",
            required = true
        )]
        session: String,
        #[arg(
            long,
            help = "Local signer mapping 'fingerprint:bunker://...' (8 hex fp, colon, URI). Repeatable.",
            required = true
        )]
        signer_bunker: Vec<String>,
        #[arg(long, help = "Share index to use for participation")]
        share: Option<u16>,
        #[arg(short, long, help = "Nostr relay URL")]
        relay: Option<String>,
        #[arg(
            long,
            help = "Seconds to wait for a matching PsbtSignatureNeeded proposal before giving up. Default 20s; the old 60s was excessive when the initiator simply wasn't online or the session id was a typo. Upper bound is enforced by keep_frost_net::DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS.",
            default_value = "20"
        )]
        timeout: u32,
    },
}

#[derive(Clone, Debug, ValueEnum)]
pub(crate) enum WalletExportFormat {
    Plain,
    Sparrow,
}

#[derive(Subcommand)]
pub(crate) enum FrostCommands {
    Generate {
        #[arg(short, long, default_value = "2")]
        threshold: u16,
        #[arg(short, long, default_value = "3")]
        shares: u16,
        #[arg(short, long, default_value = "default")]
        name: String,
        #[arg(long, help = "Generate a FROST-Ed25519 group (for release signing)")]
        ed25519: bool,
        #[arg(
            long,
            help = "Write the minisign public key for the group to this path (Ed25519 only)"
        )]
        pubkey_out: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with = "ed25519",
            help = "Derive the wallet from the group's public key instead of a random chaincode. Anyone who knows the group's Nostr public key can see every address and transaction of this wallet. Needed only for a group that will include a keep-esp32 hardware signer until its firmware stores a chaincode."
        )]
        legacy_chaincode: bool,
    },
    Split {
        #[arg(short, long)]
        key: String,
        #[arg(short, long, default_value = "2")]
        threshold: u16,
        #[arg(short, long, default_value = "3")]
        shares: u16,
        #[arg(
            long,
            help = "Retain the original single-key Nostr key after splitting (default: delete it so threshold security is actually in effect)"
        )]
        keep_original: bool,
        #[arg(
            long,
            help = "Derive the wallet of a new group from the group's public key instead of a random chaincode. Anyone who knows the group's Nostr public key can see every address and transaction of this wallet. Needed only for a group that will include a keep-esp32 hardware signer until its firmware stores a chaincode. It picks the chain of a new group only: a group this vault already holds shares or a wallet of stays on its chain, and a group with its own chaincode cannot be converted to the legacy one. Pass it as well to restore a legacy wallet this vault knows nothing of, such as splitting the original key of a legacy group with no share or wallet descriptor of it stored here, or the new shares get a random chaincode and a different wallet."
        )]
        legacy_chaincode: bool,
    },
    List,
    Export {
        #[arg(short, long)]
        share: u16,
        #[arg(short, long)]
        group: String,
        #[arg(short, long, default_value = "bech32")]
        format: ExportFormat,
    },
    Import,
    /// Delete a stored FROST share from the vault (audit-logged)
    DeleteShare {
        #[arg(short, long, help = "FROST group npub or hex")]
        group: String,
        #[arg(short, long, help = "Share identifier (1-indexed)")]
        share: u16,
    },
    /// Verify a BIP-340 Schnorr signature against a FROST group pubkey
    Verify {
        #[arg(short, long, help = "Message hex (the bytes that were signed)")]
        message: String,
        #[arg(short, long, help = "FROST group npub or hex pubkey")]
        group: String,
        #[arg(short, long, help = "64-byte schnorr signature as hex")]
        signature: String,
    },
    Sign {
        #[arg(short, long)]
        message: String,
        #[arg(short, long)]
        group: String,
        #[arg(long)]
        interactive: bool,
        #[arg(
            long,
            help = "Warden URL for policy check (e.g., http://localhost:3000)"
        )]
        warden_url: Option<String>,
    },
    Refresh {
        #[arg(short, long)]
        group: String,
    },
    Network {
        // Boxed because `Serve` carries enough flags to make this the enum's
        // largest variant by a wide margin, and every other `FrostCommands`
        // would then be padded to its size.
        #[command(subcommand)]
        command: Box<FrostNetworkCommands>,
    },
    Hardware {
        #[command(subcommand)]
        command: FrostHardwareCommands,
    },
}

#[derive(Subcommand)]
pub(crate) enum FrostNetworkCommands {
    Serve {
        #[arg(short, long)]
        group: String,
        #[arg(short, long)]
        relay: Option<String>,
        #[arg(short, long)]
        share: Option<u16>,
        #[arg(long, help = "Automatically contribute xpub to descriptor proposals")]
        auto_contribute_descriptor: bool,
        /// Refuse FROST sign requests labeled `message_type="raw"`.
        ///
        /// Without this, an authorized requester can have co-signers blind-sign
        /// any 32-byte digest framed as raw, including a Bitcoin taproot sighash.
        /// Recommended on groups that also coordinate a wallet descriptor.
        /// See #524 for the deeper protocol-level fix.
        #[arg(long)]
        refuse_raw_sign: bool,
        /// Refuse any sign request that does not carry a structured payload the
        /// co-signer can recompute the digest from (#529). Combined with
        /// --refuse-raw-sign this closes the cross-domain label spoof for hybrid
        /// Nostr + Bitcoin groups. Default off; enable once all peers attach
        /// structured payloads.
        #[arg(long)]
        require_structured_sign: bool,
        /// A destination this node may co-sign a key-path spend to, repeatable.
        /// Every output of the spend must pay one of these, change included, so
        /// list the group's change address too. Only the output script is
        /// compared, so the address network prefix is not enforced. With no
        /// destination given, key-path spends are refused.
        #[arg(long, value_name = "ADDRESS")]
        key_spend_to: Vec<String>,
        /// The most, in satoshis, that one key-path spend may consume for this
        /// node to co-sign it: its outputs plus its fee, so a spend cannot pay
        /// an allowed destination a token amount and burn the rest to miners.
        /// Change counts too, so this has to cover what the inputs supply.
        /// Required for --key-spend-to to take effect: without it, key-path
        /// spends are refused. Per spend, with no limit across spends, and it
        /// bounds only key-path spends: raw digests and nostr events are
        /// governed separately by --refuse-raw-sign and
        /// --require-structured-sign.
        #[arg(long, value_name = "SATS")]
        key_spend_max_sats: Option<u64>,
        /// The most, in satoshis, that one key-path spend may leave in fees for
        /// this node to co-sign it. Required alongside the other two: the
        /// consumed cap alone cannot bound the fee, because a cap large enough
        /// to permit a real spend is at least the value of that spend's inputs,
        /// and within such a cap a request can pay a token amount to an allowed
        /// destination and burn the rest to miners.
        #[arg(long, value_name = "SATS")]
        key_spend_max_fee_sats: Option<u64>,
        /// The most, in satoshis, that the key-path spends this node co-signs
        /// may consume in total over any rolling 24 hours. Required alongside
        /// the other three: the per-spend bounds say nothing about how many
        /// spends there are, and with the group's change address allowed a
        /// member can repeat a passing spend until the balance is gone.
        ///
        /// This bounds the node's own participation, not the group's spending. A
        /// refused request makes the requester fail over to another co-signer,
        /// whose total is its own, so divide by the number of co-signers that
        /// opt in. Saved in the vault directory on every approval, so a
        /// restart resumes it, and an approval that cannot be saved is refused.
        ///
        /// It bounds signatures issued, not funds at risk: a signature does not
        /// expire, so a member can take the full total every day and broadcast
        /// everything it collected at once. Read it as how much this node is
        /// willing to have signed per day.
        ///
        /// It is also a denial-of-service surface, unavoidably: the amounts come
        /// from prevouts the requester asserts and this node has no chain access
        /// to check them, so any share holder can fill the total with one sham
        /// request at no cost in real satoshis and stop this node co-signing
        /// until the window rolls.
        #[arg(long, value_name = "SATS")]
        key_spend_max_daily_sats: Option<u64>,
        /// The group wallet's external descriptor (`tr(.../0/*)`, as `keep
        /// wallet show` prints it), refused unless it is key-only with this
        /// group's key. An output whose PSBT key origin names a change index,
        /// and that pays the change branch's script at that index, counts as
        /// the group's change when the index is below
        /// --key-spend-change-lookahead past --key-spend-change-from, so a
        /// wallet that takes a
        /// fresh change address for every spend needs none listed, and the caps
        /// and the daily total count only what leaves the group. Needs the four
        /// flags above.
        #[arg(long, value_name = "DESCRIPTOR")]
        key_spend_change_descriptor: Option<String>,
        /// The wallet's next change index, the next_index (not the end of
        /// range) that Knots' or Core's listdescriptors shows for the change
        /// descriptor. Default 0. The co-signer never
        /// moves it by itself, since it cannot tell a spend it approved from one
        /// the wallet saw, so raise it as a busy wallet's change advances.
        /// Needs --key-spend-change-descriptor.
        #[arg(long, value_name = "INDEX")]
        key_spend_change_from: Option<u32>,
        /// How many unused change addresses the wallet keeps ahead of its next
        /// one, Knots' or Core's -keypool. Default 1000. Needs
        /// --key-spend-change-descriptor.
        #[arg(long, value_name = "N")]
        key_spend_change_lookahead: Option<u32>,
        /// TOML file pinning each peer's TPM attestation key and the reference
        /// PCRs they must quote. The node verifies a peer's measured-boot state
        /// against this before answering its OPRF evaluation requests. Required
        /// unless `--insecure-no-attestation` is set.
        #[arg(long, value_name = "FILE")]
        attestation_config: Option<PathBuf>,
        /// Run without a peer-attestation policy (test/dev only). The OPRF
        /// oracle independently requires a `Verified` peer, so with no policy no
        /// peer is ever verified and the node serves NO OPRF evaluations; it
        /// still participates in FROST coordination. Mutually exclusive with
        /// `--attestation-config`.
        #[arg(long)]
        insecure_no_attestation: bool,
        /// Act as an OPRF holder: load this 64-byte OPRF key share at boot so the
        /// node answers evaluation requests, and seal a freshly enrolled share
        /// here. If the file is absent the node serves without a share until one
        /// is enrolled (see --oprf-dealer).
        #[arg(long, value_name = "FILE")]
        oprf_share_file: Option<PathBuf>,
        /// Pin the share index allowed to deal this node an OPRF enrollment. Set
        /// it to the box's index to accept a share only from the designated
        /// dealer; without it, enrollment is refused fail-closed.
        #[arg(long, value_name = "INDEX")]
        oprf_dealer: Option<u16>,
        /// Auto-answer OPRF evaluation requests instead of declining them (the
        /// default). Safe only because the oracle already requires the requester
        /// to have VERIFIED attestation and is rate-limited; this is the explicit
        /// opt-in for an autonomous holder (e.g. a replica) that must answer
        /// attested requests unattended. Leave off to gate each eval behind a human.
        /// RESIDUAL RISK: the rate limiter is best-effort (an admitted peer can
        /// rotate transport identity to reset it), so attestation becomes the sole
        /// human-free gate and a single compromised-but-Verified peer can obtain
        /// effectively unbounded evaluations of the low-entropy unlock input,
        /// removing brute-force protection. Enable ONLY where every Verified peer
        /// is fully trusted, and pin strict PCRs.
        #[arg(long)]
        oprf_auto_approve: bool,
        /// Attach a TPM quote to this node's announces (e.g. device:/dev/tpmrm0)
        /// so peers can verify it and a holder can pin it via
        /// `attestation-provision`. Needs the tpm-attestation build feature.
        #[arg(long, value_name = "TCTI")]
        tpm_tcti: Option<String>,
        /// Coercion resistance: the pinned duress-beacon npub from
        /// `duress-provision`. When set (with --duress-beacon-salt), entering the
        /// duress credential at the password prompt fails closed (the vault stays
        /// locked, no OPRF share is loaded, so the box drops below threshold) and
        /// publishes a signed duress beacon, indistinguishable from a normal start.
        #[arg(long, value_name = "NPUB", requires = "duress_beacon_salt")]
        duress_beacon_pubkey: Option<String>,
        /// Coercion resistance: the hex salt printed by `duress-provision`, used to
        /// re-derive and detect the duress credential. Set together with
        /// --duress-beacon-pubkey.
        #[arg(long, value_name = "HEX", requires = "duress_beacon_pubkey")]
        duress_beacon_salt: Option<String>,
        /// Coercion resistance: file holding the other members' transport keys,
        /// which the duress beacon is gift-wrapped to (NIP-59, metadata-private).
        /// A coerced holder never unlocks the share those keys derive from, so
        /// every genuine start records each member whose announce is bound to the
        /// group, and a duress start reads them back. Required with
        /// --duress-beacon-pubkey, which is refused until at least one member is
        /// recorded; pass this flag alone first. Keep it beside --duress-state-file.
        #[arg(long, value_name = "FILE")]
        duress_recipients_file: Option<PathBuf>,
        /// Coercion resistance: a group holder's duress-beacon npub to TRUST.
        /// Repeatable. Receiving a verified beacon signed by any pinned key freezes
        /// this node: it refuses co-signing and OPRF evaluations (fail-closed) until
        /// an out-of-band operator clear. These are OTHER holders' beacon pubkeys
        /// (from their `duress-provision`), distinct from this node's own
        /// --duress-beacon-pubkey trigger.
        #[arg(long = "duress-beacon-pin", value_name = "NPUB")]
        duress_beacon_pins: Vec<String>,
        /// Coercion resistance: file that makes a duress freeze STICKY across
        /// reboot. On a freeze the state is written here; at startup an existing
        /// file re-freezes the node before it serves, so a restart cannot silently
        /// resume answering. Only an out-of-band operator clear (removing/clearing
        /// this file) lifts the freeze. MUST be passed on every start: omitting it
        /// on a later start resumes un-frozen. Place it in a root-owned,
        /// non-writable directory so a non-owner cannot delete the marker.
        #[arg(long, value_name = "FILE")]
        duress_state_file: Option<PathBuf>,
    },
    Peers {
        #[arg(short, long)]
        group: String,
        #[arg(short, long)]
        relay: Option<String>,
    },
    /// Provision a duress credential: derive and print the duress-beacon pubkey
    /// (to pin with the cluster) and salt (to configure on `serve`). The
    /// credential is never stored. Coercion resistance (inc1b).
    DuressProvision,
    /// Clear a sticky duress freeze via a delayed, cancelable operator action
    /// (Argent-style): `initiate` starts a delay window (box stays frozen),
    /// `cancel` aborts it, `execute` lifts the freeze once the delay elapses.
    /// A running `serve` stays frozen until restarted. The delay defends only the
    /// CLI-confined coercion case; the real boundary is filesystem permissions,
    /// the state directory MUST be root-owned and not operator-writable, since a
    /// party with directory write can delete the freeze file directly.
    DuressClear {
        /// The `--duress-state-file` the node was served with.
        #[arg(long, value_name = "FILE")]
        state_file: PathBuf,
        /// Which step of the delayed clear to perform.
        #[arg(value_enum)]
        action: DuressClearAction,
        /// For `initiate`: seconds to wait before the clear may be executed.
        #[arg(long, value_name = "SECS",
            default_value_t = crate::commands::frost_network::DEFAULT_DURESS_CLEAR_DELAY_SECS)]
        delay_secs: u64,
    },
    /// Author an attestation-config from observed announces (trust-on-first-use).
    AttestationProvision {
        #[arg(short, long, help = "FROST group npub")]
        group: String,
        #[arg(short, long, help = "Coordination relay URL")]
        relay: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Write the attestation policy TOML here"
        )]
        out: PathBuf,
        #[arg(
            long,
            default_value = "25",
            help = "Seconds to listen for announces (>= one announce interval)"
        )]
        wait: u64,
        #[arg(
            long = "expected-pcr",
            value_name = "INDEX=HEX",
            help = "Pin a known-good reference PCR value (e.g. 11=<64 hex> for measured-boot): a peer whose attested PCR at that index differs is REFUSED instead of trust-on-first-use pinned. Repeatable."
        )]
        expected_pcr: Vec<String>,
    },
    Dkg {
        #[arg(
            short,
            long,
            help = "Group name this device enrolled its subkey under (`group-subkey --group`)"
        )]
        group: String,
        #[arg(
            long,
            help = "Group id printed by `keep frost network group-create` (64 hex characters)"
        )]
        group_id: String,
        #[arg(
            short,
            long,
            default_value = "2",
            help = "Signature threshold (t in t-of-n)"
        )]
        threshold: u8,
        #[arg(short = 'n', long, default_value = "3", help = "Total participants")]
        participants: u8,
        #[arg(short = 'i', long, help = "Our participant index (1-indexed)")]
        index: u8,
        #[arg(
            long,
            help = "Participant per-group subkeys in index order, as printed by \
                    `group-create`. Repeat once per participant. With these the roster \
                    is checked against --group-id here and never read from the relay; \
                    without them it is fetched from a roster published with \
                    `group-create --publish`."
        )]
        participant_subkey: Vec<String>,
        #[arg(
            long,
            requires = "participant_subkey",
            help = "Group name the coordinator passed to `group-create --name`, if it \
                    differs from --group. Only used with --participant-subkey."
        )]
        name: Option<String>,
        #[arg(short, long)]
        relay: Option<String>,
        #[arg(
            long,
            help = "Not supported: keep-esp32 device protocol 2 has no on-device DKG, \
                    so this is refused. Run software DKG (omit this flag), then move \
                    the share with `keep frost hardware import`."
        )]
        hardware: Option<String>,
        #[arg(
            long,
            help = "Derive the wallet from the group's public key instead of a random chaincode the participants agree on. Every participant must pass it, or the DKG aborts. Anyone who knows the group's Nostr public key can see every address and transaction of this wallet. Needed only for a group that will include a keep-esp32 hardware signer until its firmware stores a chaincode."
        )]
        legacy_chaincode: bool,
        #[arg(
            long,
            help = "Vault path override for software DKG. Defaults to the global \
                    --path / configured vault; the finalized share is stored here \
                    encrypted under the vault key."
        )]
        path: Option<std::path::PathBuf>,
    },
    /// Enroll this device's per-group signing subkey (§3) and print its pubkey
    /// to hand to the coordinator. Run once per group before `dkg`.
    GroupSubkey {
        #[arg(short, long, help = "Group name the subkey signs for")]
        group: String,
        #[arg(
            long,
            help = "Vault path override. Defaults to the global --path / configured vault."
        )]
        path: Option<std::path::PathBuf>,
    },
    Sign {
        #[arg(short, long)]
        group: String,
        #[arg(short, long, help = "Message hex (the bytes that get signed)")]
        message: String,
        #[arg(short, long)]
        relay: Option<String>,
        #[arg(short, long)]
        share: Option<u16>,
        #[arg(long, help = "Hardware signer device path (e.g., /dev/ttyACM0)")]
        hardware: Option<String>,
        #[arg(
            long,
            help = "Warden URL for policy check (e.g., http://localhost:3000)"
        )]
        warden_url: Option<String>,
        #[arg(
            short,
            long,
            help = "Signature threshold for hardware signing (defaults to the vault share's, and cannot be lower)"
        )]
        threshold: Option<u16>,
        #[arg(
            short = 'n',
            long,
            help = "Total participants for hardware signing (defaults to the vault share's)"
        )]
        participants: Option<u16>,
    },
    /// Build a Nostr event with the FROST group pubkey as the author,
    /// FROST-sign its canonical event id across peers, and emit the signed
    /// event as JSON.
    SignEvent {
        #[arg(short, long, help = "FROST group npub (event author)")]
        group: String,
        #[arg(short, long, help = "Nostr event kind")]
        kind: u16,
        #[arg(short, long, help = "Event content")]
        content: String,
        #[arg(short, long, help = "Coordination relay URL")]
        relay: Option<String>,
        #[arg(short, long, help = "Local share index to use")]
        share: Option<u16>,
        #[arg(
            long,
            help = "Hardware signer device path (not yet supported for sign-event, see follow-up)"
        )]
        hardware: Option<String>,
    },
    GroupCreate {
        #[arg(long, help = "Group name/identifier")]
        name: String,
        #[arg(short, long, help = "Signature threshold (t in t-of-n)")]
        threshold: u8,
        #[arg(short = 'n', long, help = "Total participants")]
        participants: u8,
        #[arg(short, long, help = "Relay URLs (can specify multiple)")]
        relay: Vec<String>,
        #[arg(
            long,
            help = "Participant per-group subkey pubkeys, in index order (§3); each \
                    printed by `keep frost network group-subkey`. Not identity npubs."
        )]
        participant_subkey: Vec<String>,
        #[arg(
            long,
            help = "Publish the roster to the relay for the CLI discovery path (§3 C2). \
                    Off by default: the roster stays local and travels in the printed `dkg` command."
        )]
        publish: bool,
    },
    /// Not supported: keep-esp32 device protocol 2 binds each nonce to one
    /// short signing session, so this is refused. Use `sign --hardware`.
    NoncePrecommit {
        #[arg(short, long)]
        group: String,
        #[arg(short, long)]
        relay: Option<String>,
        #[arg(long, help = "Hardware signer device path")]
        hardware: String,
        #[arg(
            short,
            long,
            default_value = "10",
            help = "Number of nonces to pre-generate"
        )]
        count: u32,
    },
    HealthCheck {
        #[arg(short, long)]
        group: String,
        #[arg(short, long)]
        relay: Option<String>,
        #[arg(short, long)]
        share: Option<u16>,
        #[arg(long, default_value = "10", help = "Timeout in seconds")]
        timeout: u64,
    },
    /// Reconstruct a LUKS key from a 2-of-3 threshold-OPRF quorum and write the
    /// 32 raw key bytes to STDOUT (pipe to `cryptsetup open --key-file -`).
    /// All progress/log output goes to STDERR; the key is the only thing on STDOUT.
    OprfUnlock {
        #[arg(short, long, help = "FROST group npub")]
        group: String,
        #[arg(short, long, help = "Coordination relay URL")]
        relay: Option<String>,
        #[arg(short, long, help = "Local FROST share index to use")]
        share: Option<u16>,
        #[arg(long, help = "LUKS volume identifier")]
        volume_id: String,
        #[arg(long, default_value = "1", help = "OPRF key epoch")]
        epoch: u32,
        #[arg(
            long,
            help = "Path to this box's 64-byte OPRF key share (TPM-unsealed at boot)"
        )]
        share_file: PathBuf,
        #[arg(
            long,
            value_name = "TCTI",
            help = "Attest this box's measured boot to holders by attaching a TPM quote to its \
                    announces. TCTI of the TPM (e.g. device:/dev/tpmrm0). Requires the \
                    tpm-attestation build feature."
        )]
        tpm_tcti: Option<String>,
    },
    /// One-time setup: act as the trusted dealer, generate the OPRF key, split
    /// it, distribute the remote shares to online holders, and write the LUKS
    /// key and this box's own OPRF share to 0600 files.
    OprfProvision {
        #[arg(short, long, help = "FROST group npub")]
        group: String,
        #[arg(short, long, help = "Coordination relay URL")]
        relay: Option<String>,
        #[arg(short, long, help = "Local FROST share index to use")]
        share: Option<u16>,
        #[arg(long, help = "LUKS volume identifier")]
        volume_id: String,
        #[arg(long, default_value = "1", help = "OPRF key epoch")]
        epoch: u32,
        #[arg(
            short,
            long,
            default_value = "2",
            help = "OPRF unlock threshold (t in t-of-n)"
        )]
        threshold: u16,
        #[arg(short = 'n', long, default_value = "3", help = "Total OPRF holders")]
        total: u16,
        #[arg(long, help = "Write the 32-byte LUKS key here (mode 0600)")]
        key_out: PathBuf,
        #[arg(
            long,
            help = "Write this box's own 64-byte OPRF share here (mode 0600)"
        )]
        share_out: PathBuf,
        #[arg(
            long,
            required = true,
            value_name = "TCTI",
            help = "Attest this box to the holders by attaching a TPM quote to its announces \
                    (e.g. device:/dev/tpmrm0). Required: holders refuse a share from an \
                    unattested dealer. Needs the tpm-attestation build feature."
        )]
        tpm_tcti: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum FrostHardwareCommands {
    Ping {
        #[arg(short, long)]
        device: String,
    },
    /// Probe attached devices and report which are keep hardware signers
    List {
        #[arg(
            short,
            long,
            help = "Probe a specific device path. If omitted, scan /dev/ttyACM*, /dev/ttyUSB*, /dev/cu.usbmodem*."
        )]
        device: Option<String>,
    },
    Import {
        #[arg(short, long)]
        device: String,
        #[arg(short, long)]
        group: String,
        #[arg(short, long)]
        share: u16,
    },
    Delete {
        #[arg(short, long)]
        device: String,
        #[arg(short, long)]
        group: String,
    },
    Sign {
        #[arg(short, long)]
        device: String,
        #[arg(short, long)]
        group: String,
        #[arg(long)]
        session_id: String,
        #[arg(
            long,
            help = "Hex frost-core SigningPackage holding every signer's commitments"
        )]
        signing_package: String,
        #[arg(
            short,
            long,
            help = "Index of the vault share the device holds (needed when the vault holds several shares of the group)"
        )]
        share: Option<u16>,
    },
    Export {
        #[arg(short, long)]
        device: String,
        #[arg(short, long)]
        group: String,
        #[arg(short, long)]
        output: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum BitcoinCommands {
    Address {
        #[arg(short, long)]
        key: String,
        #[arg(short, long, default_value = "1")]
        count: u32,
        #[arg(
            long,
            help = "Bitcoin network: mainnet, testnet, signet, regtest. Required; no default to prevent silent testnet outputs (fund-loss risk if treated as mainnet)."
        )]
        network: String,
    },
    Descriptor {
        #[arg(short, long)]
        key: String,
        #[arg(long, default_value = "0")]
        account: u32,
        #[arg(
            long,
            help = "Bitcoin network: mainnet, testnet, signet, regtest. Required; no default."
        )]
        network: String,
    },
    Sign {
        #[arg(short, long)]
        key: String,
        #[arg(long)]
        psbt: String,
        #[arg(short, long)]
        output: Option<String>,
        #[arg(
            long,
            help = "Bitcoin network: mainnet, testnet, signet, regtest. Required; no default."
        )]
        network: String,
        /// Sign without asking for confirmation. KEEP_YES does not skip this prompt.
        #[arg(long)]
        yes: bool,
    },
    Analyze {
        #[arg(short, long)]
        psbt: String,
        #[arg(
            long,
            help = "Bitcoin network: mainnet, testnet, signet, regtest. Required; no default."
        )]
        network: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn split_legacy_chaincode_help_names_its_reach() {
        let mut cli = Cli::command();
        let split = cli
            .find_subcommand_mut("frost")
            .unwrap()
            .find_subcommand_mut("split")
            .unwrap();
        let help = split
            .get_arguments()
            .find(|a| a.get_id() == "legacy_chaincode")
            .and_then(|a| a.get_help())
            .unwrap()
            .to_string();
        assert!(help.contains("new group only"), "{help}");
        assert!(help.contains("cannot be converted"), "{help}");
        assert!(help.contains("knows nothing of"), "{help}");
    }

    /// The admin commands and the bridge expect the gateway's own user, the
    /// one its systemd unit runs it as.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_gateway_user_defaults_to_keep_gateway() {
        let cli = Cli::try_parse_from(["keep", "gateway", "status"]).unwrap();
        let Commands::Gateway {
            command: GatewayCommands::Status { target },
        } = cli.command
        else {
            panic!("not gateway status");
        };
        assert_eq!(target.gateway_user, "keep-gateway");
        let cli = Cli::try_parse_from(["keep", "agent", "connect", "--token-file", "t"]).unwrap();
        let Commands::Agent {
            command: AgentCommands::Connect { gateway_user, .. },
        } = cli.command
        else {
            panic!("not agent connect");
        };
        assert_eq!(gateway_user, "keep-gateway");
        let unit = include_str!("../../contrib/systemd/keep-gateway.service");
        assert!(
            unit.lines().any(|l| l == "User=keep-gateway"),
            "the unit's user"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gateway_serve_takes_an_approval_deadline_of_30_to_120_seconds() {
        let serve = |deadline: &str| {
            Cli::try_parse_from(["keep", "gateway", "serve", "--approval-deadline", deadline])
        };
        for deadline in ["29", "121", "0"] {
            assert!(serve(deadline).is_err(), "{deadline}");
        }
        for deadline in ["30", "120"] {
            assert!(serve(deadline).is_ok(), "{deadline}");
        }
    }

    #[test]
    fn bitcoin_sign_short_p_is_global_path_not_psbt() {
        let cli = Cli::try_parse_from([
            "keep",
            "-p",
            "/tmp/vault",
            "bitcoin",
            "sign",
            "--key",
            "main",
            "--psbt",
            "/tmp/unsigned.psbt",
            "--network",
            "mainnet",
        ])
        .expect("parse bitcoin sign args");

        assert_eq!(cli.path, Some(PathBuf::from("/tmp/vault")));

        let Commands::Bitcoin { command } = cli.command else {
            panic!("expected bitcoin command");
        };
        let BitcoinCommands::Sign { psbt, .. } = command else {
            panic!("expected bitcoin sign command");
        };
        assert_eq!(psbt, "/tmp/unsigned.psbt");
    }

    #[test]
    fn secret_add_threshold_parses_oprf_options() {
        let cli = Cli::try_parse_from([
            "keep",
            "secret",
            "add",
            "--name",
            "vault-key",
            "--threshold",
            "--group",
            "npub1group",
            "--share-file",
            "/run/oprf.share",
            "--epoch",
            "2",
        ])
        .expect("parse secret add --threshold");
        let Commands::Secret { command } = cli.command else {
            panic!("expected secret command");
        };
        let SecretCommands::Add {
            name,
            threshold,
            epoch,
            oprf,
            ..
        } = command
        else {
            panic!("expected secret add");
        };
        assert_eq!(name, "vault-key");
        assert!(threshold);
        assert_eq!(epoch, 2);
        assert_eq!(oprf.group.as_deref(), Some("npub1group"));
        assert_eq!(oprf.share_file, Some(PathBuf::from("/run/oprf.share")));
    }

    #[test]
    fn secret_get_parses_oprf_options() {
        let cli = Cli::try_parse_from([
            "keep",
            "secret",
            "get",
            "vault-key",
            "--group",
            "npub1group",
            "--share",
            "2",
        ])
        .expect("parse secret get with oprf options");
        let Commands::Secret { command } = cli.command else {
            panic!("expected secret command");
        };
        let SecretCommands::Get { name, oprf } = command else {
            panic!("expected secret get");
        };
        assert_eq!(name, "vault-key");
        assert_eq!(oprf.group.as_deref(), Some("npub1group"));
        assert_eq!(oprf.share, Some(2));
    }

    #[test]
    fn secret_add_oprf_args_without_threshold_are_detectable() {
        // The handler fails closed on this combination; here we pin that the parse
        // surfaces it (OPRF args present, threshold flag absent) so the guard fires.
        let cli = Cli::try_parse_from([
            "keep",
            "secret",
            "add",
            "--name",
            "x",
            "--group",
            "npub1group",
        ])
        .expect("parse secret add with oprf arg but no --threshold");
        let Commands::Secret {
            command: SecretCommands::Add {
                threshold, oprf, ..
            },
        } = cli.command
        else {
            panic!("expected secret add");
        };
        assert!(!threshold, "no --threshold flag");
        assert!(
            oprf.any_present(),
            "OPRF args present -> handler must reject without --threshold"
        );
    }

    #[test]
    fn frost_serve_accepts_duress_recipients_file_flag() {
        let cli = Cli::try_parse_from([
            "keep",
            "frost",
            "network",
            "serve",
            "--group",
            "npub1group",
            "--duress-beacon-pubkey",
            "npub1beacon",
            "--duress-beacon-salt",
            "00",
            "--duress-recipients-file",
            "/var/lib/keep/duress.recipients",
        ])
        .expect("parse serve with --duress-recipients-file");

        let Commands::Frost { command } = cli.command else {
            panic!("expected frost command");
        };
        let FrostCommands::Network { command } = command else {
            panic!("expected frost network command");
        };
        let command = *command;
        let FrostNetworkCommands::Serve {
            duress_recipients_file,
            ..
        } = command
        else {
            panic!("expected frost network serve command");
        };
        assert_eq!(
            duress_recipients_file,
            Some(PathBuf::from("/var/lib/keep/duress.recipients"))
        );
    }

    #[test]
    fn bitcoin_sign_help_does_not_show_short_psbt_flag() {
        let mut command = Cli::command();
        let help = command
            .find_subcommand_mut("bitcoin")
            .expect("bitcoin subcommand")
            .find_subcommand_mut("sign")
            .expect("sign subcommand")
            .render_help()
            .to_string();

        assert!(help.contains("--psbt <PSBT>"));
        assert!(!help.contains("-p, --psbt"));
    }
}

#[derive(Subcommand)]
pub(crate) enum EnclaveCommands {
    Status {
        #[arg(long, default_value = "16")]
        cid: u32,
        #[arg(long, help = "Use mock enclave for local testing")]
        local: bool,
    },
    Verify {
        #[arg(long, default_value = "16")]
        cid: u32,
        #[arg(long)]
        pcr0: Option<String>,
        #[arg(long)]
        pcr1: Option<String>,
        #[arg(long)]
        pcr2: Option<String>,
        #[arg(long, help = "Use mock enclave for local testing")]
        local: bool,
        #[arg(
            long,
            help = "INSECURE: skip PCR matching (cert-chain + nonce still verified). \
                    Dev/testing only; does NOT bind the attestation to a known image (#577)."
        )]
        insecure_no_pcrs: bool,
    },
    GenerateKey {
        #[arg(short, long)]
        name: String,
        #[arg(long, default_value = "16")]
        cid: u32,
        #[arg(long, help = "Use mock enclave for local testing")]
        local: bool,
    },
    Sign {
        #[arg(short, long)]
        key: String,
        #[arg(short, long)]
        message: String,
        #[arg(long, default_value = "16")]
        cid: u32,
        #[arg(long, help = "Use mock enclave for local testing")]
        local: bool,
    },
    ImportKey {
        #[arg(short, long)]
        name: String,
        #[arg(long, help = "Import from keep vault key")]
        from_vault: Option<String>,
        #[arg(long, default_value = "16")]
        cid: u32,
        #[arg(long, help = "Use mock enclave for local testing")]
        local: bool,
    },
}
