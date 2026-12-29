// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#![deny(unsafe_code)]

mod cli;
mod commands;
mod config;
mod ipc;
mod output;
mod panic;
#[cfg(windows)]
mod panic_windows;
mod pinning;
mod signer;
mod tui;
#[cfg(feature = "warden")]
mod warden;

use std::sync::atomic::{AtomicU64, Ordering};

use clap::Parser;
use tracing::debug;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::EnvFilter;

use keep_core::crypto::disable_mlock;
use keep_core::error::Result;

use crate::cli::*;
use crate::config::Config;
use crate::output::Output;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Set by a command that shuts down cleanly on SIGINT or SIGTERM instead of
/// exiting at once.
pub(crate) static GRACEFUL_STOP: std::sync::OnceLock<std::sync::Arc<tokio::sync::Notify>> =
    std::sync::OnceLock::new();

/// Set by the first signal a graceful command receives.
static STOP_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn next_request_id() -> String {
    let id = REQUEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("req-{id:08x}")
}

fn init_logging() {
    let use_json = std::env::var("KEEP_LOG_JSON").is_ok();
    // Downgrade `nostr-relay-pool` from default error level to warn. That
    // crate logs `Impossible to handle relay message: subscription not found`
    // at ERROR during normal FROST coordination (we frequently close and
    // re-open ephemeral subscriptions). The error is recoverable; the noise
    // is misleading. Operators can re-enable via RUST_LOG=nostr_relay_pool=error.
    // The inject worker's HTTP and TLS stack would log request headers, a
    // secret among them, at debug and trace, and a RUST_LOG directive for any
    // of its modules would override a cap on its crates: the worker logs at
    // warn, whatever RUST_LOG says.
    // The signer's standard error goes into the node's RPC errors and debug.log,
    // and the node reports only its first line, which has to be the error; a
    // RUST_LOG inherited from the node does not apply to it.
    let filter = if std::env::args_os().any(|a| a == "inject-worker") {
        EnvFilter::new("warn")
    } else if std::env::args_os().any(|a| a == "signer") {
        EnvFilter::new("off")
    } else {
        EnvFilter::from_default_env().add_directive(
            "nostr_relay_pool=warn"
                .parse()
                .expect("static directive is valid"),
        )
    };

    // Logs MUST go to stderr: commands like `frost network oprf-unlock` emit the raw
    // 32-byte LUKS key as the ONLY thing on stdout (a boot gate reads it with
    // `cryptsetup --keyfile-size 32`), so a single log line on stdout would corrupt the
    // key. `tracing_subscriber::fmt()` defaults to stdout, hence the explicit writer.
    if use_json {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_span_events(FmtSpan::CLOSE)
            .with_current_span(true)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .without_time()
            .with_span_events(FmtSpan::CLOSE)
            .with_writer(std::io::stderr)
            .init();
    }
}

fn main() {
    init_logging();
    panic::install();
    keep_frost_net::install_default_crypto_provider();

    ctrlc::set_handler(|| {
        // A command that stops cleanly on a signal (the agent gateway) is told
        // to, and exits once it has written out its state.
        // A second signal exits at once, should stopping hang.
        if let Some(stop) = GRACEFUL_STOP.get() {
            if !STOP_REQUESTED.swap(true, Ordering::SeqCst) {
                stop.notify_one();
                return;
            }
        }
        // Restore raw mode, but emit LeaveAlternateScreen only if the TUI actually
        // entered the alt screen -- otherwise this signal (incl. the SIGTERM the
        // frost gate sends on a fail-closed oprf-unlock) would leak the escape onto
        // a command's key-only stdout (keep-node-95y).
        tui::restore_terminal();
        std::process::exit(130);
    })
    .ok();

    let out = Output::new();

    if let Err(e) = run(&out) {
        out.error(&e.to_string());
        std::process::exit(1);
    }
}

#[tracing::instrument(skip(out), fields(request_id = %next_request_id()))]
fn run(out: &Output) -> Result<()> {
    // No command takes an agent token as an argument, where it would sit in
    // process lists and logs; refused before parsing, which echoes a stray
    // argument back in its error.
    if std::env::args_os()
        .skip(1)
        .any(|a| a.to_string_lossy().contains(keep_core::agent::TOKEN_PREFIX))
    {
        return Err(keep_core::error::KeepError::InvalidInput(
            "an argument holds an agent token; put the token in a file readable by its owner \
             alone and pass that file's path with --token-file"
                .into(),
        ));
    }
    let cli = Cli::parse();
    // The bridge needs neither the vault nor the configuration, and may run
    // where neither exists.
    #[cfg(target_os = "linux")]
    if let Commands::Agent {
        command:
            AgentCommands::Connect {
                token_file,
                socket,
                gateway_user,
            },
    } = &cli.command
    {
        return commands::agent::cmd_agent_connect(token_file, socket, gateway_user);
    }
    #[cfg(target_os = "linux")]
    if let Commands::Agent {
        command:
            AgentCommands::SshAgent {
                token_file,
                listen,
                socket,
                gateway_user,
            },
    } = &cli.command
    {
        return commands::agent::cmd_agent_ssh_agent(token_file, listen, socket, gateway_user);
    }
    // The relay helper runs as a user with no vault, and a channel key is
    // made before any vault is involved.
    #[cfg(target_os = "linux")]
    if let Commands::Gateway {
        command:
            command @ (GatewayCommands::Relay { .. }
            | GatewayCommands::ChannelKey { .. }
            | GatewayCommands::InjectWorker {}),
    } = cli.command
    {
        return commands::gateway::dispatch_without_vault(command);
    }
    let cfg = Config::load()?;

    if cli.no_mlock {
        disable_mlock();
    }

    let path = match cli.path {
        Some(p) => p,
        None => cfg.vault_path()?,
    };
    let hidden = cli.hidden;

    debug!(path = %path.display(), hidden, "starting command");

    match cli.command {
        Commands::Init { size } => commands::vault::cmd_init(out, &path, hidden, size),
        Commands::Generate { name, force } => {
            commands::vault::cmd_generate(out, &path, &name, hidden, force)
        }
        Commands::Import { name, force } => {
            commands::vault::cmd_import(out, &path, &name, hidden, force)
        }
        Commands::List => commands::vault::cmd_list(out, &path, hidden),
        Commands::Export { name } => commands::vault::cmd_export(out, &path, &name, hidden),
        Commands::Delete { name } => commands::vault::cmd_delete(out, &path, &name, hidden),
        Commands::RotatePassword => commands::vault::cmd_rotate_password(out, &path),
        Commands::RotateDataKey => commands::vault::cmd_rotate_data_key(out, &path),
        Commands::Secret { command } => match command {
            SecretCommands::Add {
                name,
                kind,
                threshold,
                epoch,
                oprf,
            } => commands::secret::cmd_secret_add(
                out,
                &path,
                &name,
                kind,
                hidden,
                threshold,
                epoch,
                &oprf,
                cfg.default_relay(),
            ),
            SecretCommands::Get { name, oprf } => commands::secret::cmd_secret_get(
                out,
                &path,
                &name,
                hidden,
                &oprf,
                cfg.default_relay(),
            ),
            SecretCommands::List => commands::secret::cmd_secret_list(out, &path, hidden),
            SecretCommands::SshKeygen { name } => {
                commands::secret::cmd_secret_ssh_keygen(out, &path, &name, hidden)
            }
            SecretCommands::SshPubkey { name } => {
                commands::secret::cmd_secret_ssh_pubkey(out, &path, &name, hidden)
            }
            SecretCommands::Rm { name } => {
                commands::secret::cmd_secret_rm(out, &path, &name, hidden)
            }
        },
        Commands::Serve {
            relay,
            headless,
            frost_group,
            frost_relay,
        } => {
            let relay = relay.unwrap_or_else(|| cfg.default_relay().to_string());
            let frost_relay = frost_relay.unwrap_or_else(|| cfg.default_relay().to_string());
            commands::serve::cmd_serve(
                out,
                &path,
                &relay,
                headless,
                hidden,
                frost_group.as_deref(),
                &frost_relay,
            )
        }
        Commands::Wallet { command } => dispatch_wallet(out, &path, &cfg, command),
        Commands::Signer(args) => {
            let relay = args.relay.as_deref().unwrap_or_else(|| cfg.default_relay());
            // The node shows only the first line of standard error, which has
            // to be the error main prints.
            commands::signer::cmd_signer(&Output::quiet(), &path, &args, relay)
        }
        Commands::Audit { command } => dispatch_audit(out, &path, command, hidden),
        Commands::Frost { command } => dispatch_frost(out, &path, &cfg, command),
        Commands::Bitcoin { command } => dispatch_bitcoin(out, &path, command),
        Commands::Enclave { command } => dispatch_enclave(out, &path, command),
        Commands::Nip46 { command } => dispatch_nip46(out, &path, command),
        Commands::Agent { command } => dispatch_agent(out, &path, command, hidden),
        #[cfg(target_os = "linux")]
        Commands::Gateway { command } => commands::gateway::dispatch(out, &path, command, hidden),
        Commands::Config { command } => dispatch_config(out, &cfg, command),
        Commands::Migrate { command } => dispatch_migrate(out, &path, command, hidden),
        Commands::Backup { output } => commands::vault::cmd_backup(out, &path, output.as_deref()),
        Commands::Restore { file, target } => commands::vault::cmd_restore(out, &file, &target),
        Commands::Sign {
            file,
            group,
            output,
            comment,
            trusted_comment,
        } => commands::frost::cmd_sign_file(
            out,
            &path,
            &file,
            &group,
            output.as_deref(),
            comment,
            trusted_comment,
        ),
        Commands::Verify { file, sig, group } => {
            commands::frost::cmd_verify_file(out, &file, &sig, &group)
        }
    }
}

fn dispatch_migrate(
    out: &Output,
    path: &std::path::Path,
    command: Option<MigrateCommands>,
    hidden: bool,
) -> Result<()> {
    match command {
        None => commands::migrate::cmd_migrate(out, path, hidden),
        Some(MigrateCommands::Status) => commands::migrate::cmd_migrate_status(out, path, hidden),
    }
}

fn dispatch_agent(
    out: &Output,
    path: &std::path::Path,
    command: AgentCommands,
    hidden: bool,
) -> Result<()> {
    match command {
        AgentCommands::Mcp {
            key,
            network,
            max_amount_sats,
            allow_address,
        } => commands::agent::cmd_agent_mcp(
            out,
            path,
            &key,
            hidden,
            network.as_deref(),
            max_amount_sats,
            allow_address,
        ),
        // Run before the vault path is resolved, in `run`.
        #[cfg(target_os = "linux")]
        AgentCommands::Connect { .. } => unreachable!("keep agent connect is dispatched earlier"),
        #[cfg(target_os = "linux")]
        AgentCommands::SshAgent { .. } => {
            unreachable!("keep agent ssh-agent is dispatched earlier")
        }
    }
}

fn dispatch_nip46(out: &Output, path: &std::path::Path, command: Nip46Commands) -> Result<()> {
    match command {
        Nip46Commands::Apps => commands::nip46::cmd_nip46_apps(out, path),
        Nip46Commands::Grant {
            pubkey,
            name,
            permissions,
            auto_approve_kinds,
            duration,
        } => commands::nip46::cmd_nip46_grant(
            out,
            path,
            &pubkey,
            &name,
            &permissions,
            &auto_approve_kinds,
            &duration,
        ),
        Nip46Commands::Revoke { pubkey } => commands::nip46::cmd_nip46_revoke(out, path, &pubkey),
        Nip46Commands::AutoApprove { kinds } => {
            commands::nip46::cmd_nip46_auto_approve(out, path, &kinds)
        }
    }
}

fn dispatch_audit(
    out: &Output,
    path: &std::path::Path,
    command: AuditCommands,
    hidden: bool,
) -> Result<()> {
    match command {
        AuditCommands::List { limit } => commands::audit::cmd_audit_list(out, path, limit, hidden),
        AuditCommands::Export { output } => {
            commands::audit::cmd_audit_export(out, path, output.as_deref(), hidden)
        }
        AuditCommands::Verify => commands::audit::cmd_audit_verify(out, path, hidden),
        AuditCommands::Acknowledge => commands::audit::cmd_audit_acknowledge(out, path, hidden),
        AuditCommands::Retention {
            max_entries,
            max_days,
            apply,
        } => commands::audit::cmd_audit_retention(out, path, max_entries, max_days, apply, hidden),
        AuditCommands::Stats => commands::audit::cmd_audit_stats(out, path, hidden),
    }
}

fn wallet_chaincode(legacy: bool) -> keep_core::frost::WalletChaincode {
    if legacy {
        keep_core::frost::WalletChaincode::Legacy
    } else {
        keep_core::frost::WalletChaincode::Random
    }
}

fn dispatch_frost(
    out: &Output,
    path: &std::path::Path,
    cfg: &Config,
    command: FrostCommands,
) -> Result<()> {
    match command {
        FrostCommands::Generate {
            threshold,
            shares,
            name,
            ed25519,
            pubkey_out,
            legacy_chaincode,
        } => commands::frost::cmd_frost_generate(
            out,
            path,
            threshold,
            shares,
            &name,
            ed25519,
            pubkey_out.as_deref(),
            wallet_chaincode(legacy_chaincode),
        ),
        FrostCommands::Split {
            key,
            threshold,
            shares,
            keep_original,
            legacy_chaincode,
        } => commands::frost::cmd_frost_split(
            out,
            path,
            &key,
            threshold,
            shares,
            keep_original,
            wallet_chaincode(legacy_chaincode),
        ),
        FrostCommands::List => commands::frost::cmd_frost_list(out, path),
        FrostCommands::Export {
            share,
            group,
            format,
        } => commands::frost::cmd_frost_export(out, path, share, &group, format),
        FrostCommands::Import => commands::frost::cmd_frost_import(out, path),
        FrostCommands::DeleteShare { group, share } => {
            commands::frost::cmd_frost_delete_share(out, path, &group, share)
        }
        FrostCommands::Verify {
            message,
            group,
            signature,
        } => commands::frost::cmd_frost_verify(out, &message, &group, &signature),
        FrostCommands::Sign {
            message,
            group,
            interactive,
            warden_url,
        } => commands::frost::cmd_frost_sign(
            out,
            path,
            &message,
            &group,
            interactive,
            warden_url.as_deref(),
        ),
        FrostCommands::Refresh { group } => commands::frost::cmd_frost_refresh(out, path, &group),
        FrostCommands::Network { command } => dispatch_frost_network(out, path, cfg, *command),
        FrostCommands::Hardware { command } => dispatch_frost_hardware(out, path, command),
    }
}

fn dispatch_frost_network(
    out: &Output,
    path: &std::path::Path,
    cfg: &Config,
    command: FrostNetworkCommands,
) -> Result<()> {
    let default_relay = cfg.default_relay();
    match command {
        FrostNetworkCommands::Serve {
            group,
            relay,
            share,
            auto_contribute_descriptor,
            refuse_raw_sign,
            require_structured_sign,
            key_spend_to,
            key_spend_max_sats,
            key_spend_max_fee_sats,
            key_spend_max_daily_sats,
            key_spend_change_descriptor,
            key_spend_change_from,
            key_spend_change_lookahead,
            attestation_config,
            insecure_no_attestation,
            oprf_share_file,
            oprf_dealer,
            oprf_auto_approve,
            tpm_tcti,
            duress_beacon_pubkey,
            duress_beacon_salt,
            duress_recipients_file,
            duress_beacon_pins,
            duress_state_file,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_serve(
                out,
                path,
                &group,
                relay,
                share,
                auto_contribute_descriptor,
                refuse_raw_sign,
                require_structured_sign,
                &key_spend_to,
                key_spend_max_sats,
                key_spend_max_fee_sats,
                key_spend_max_daily_sats,
                key_spend_change_descriptor.as_deref(),
                key_spend_change_from,
                key_spend_change_lookahead,
                attestation_config.as_deref(),
                insecure_no_attestation,
                oprf_share_file.as_deref(),
                oprf_dealer,
                oprf_auto_approve,
                tpm_tcti.as_deref(),
                duress_beacon_pubkey.as_deref(),
                duress_beacon_salt.as_deref(),
                &duress_beacon_pins,
                duress_state_file.as_deref(),
                duress_recipients_file.as_deref(),
            )
        }
        FrostNetworkCommands::Peers { group, relay } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_peers(out, path, &group, relay)
        }
        FrostNetworkCommands::DuressProvision => {
            commands::frost_network::cmd_frost_network_duress_provision(out, path)
        }
        FrostNetworkCommands::DuressClear {
            state_file,
            action,
            delay_secs,
        } => commands::frost_network::cmd_frost_network_duress_clear(
            out,
            &state_file,
            action,
            delay_secs,
        ),
        FrostNetworkCommands::AttestationProvision {
            group,
            relay,
            out: out_path,
            wait,
            expected_pcr,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_attestation_provision(
                out,
                path,
                &group,
                relay,
                &out_path,
                wait,
                &expected_pcr,
            )
        }
        FrostNetworkCommands::Dkg {
            group,
            group_id,
            threshold,
            participants,
            index,
            participant_subkey,
            name,
            relay,
            hardware,
            legacy_chaincode,
            path: dkg_path,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            // Software DKG needs a vault; honor an explicit --path override but
            // otherwise fall back to the globally resolved vault path like every
            // other frost command, instead of erroring on a missing --path.
            // §3/#674: the per-group signing subkey is loaded from the vault, so
            // BOTH hardware and software paths require a vault.
            let vault_path = dkg_path.as_deref().or(Some(path));
            commands::frost_network::cmd_frost_network_dkg(
                out,
                &group,
                &group_id,
                threshold,
                participants,
                index,
                name.as_deref(),
                &participant_subkey,
                relay,
                hardware.as_deref(),
                wallet_chaincode(legacy_chaincode),
                vault_path,
            )
        }
        FrostNetworkCommands::GroupSubkey {
            group,
            path: subkey_path,
        } => {
            let vault_path = subkey_path.as_deref().unwrap_or(path);
            commands::frost_network::cmd_frost_network_group_subkey(out, &group, vault_path)
        }
        FrostNetworkCommands::Sign {
            group,
            message,
            relay,
            share,
            hardware,
            warden_url,
            threshold,
            participants,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_sign(
                out,
                path,
                &group,
                &message,
                relay,
                share,
                hardware.as_deref(),
                warden_url.as_deref(),
                threshold,
                participants,
            )
        }
        FrostNetworkCommands::SignEvent {
            group,
            kind,
            content,
            relay,
            share,
            hardware,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_sign_event(
                out,
                path,
                &group,
                kind,
                &content,
                relay,
                share,
                hardware.as_deref(),
            )
        }
        FrostNetworkCommands::GroupCreate {
            name,
            threshold,
            participants,
            relay,
            participant_subkey,
            publish,
        } => {
            let relay = if relay.is_empty() {
                vec![default_relay.to_string()]
            } else {
                relay
            };
            commands::frost_network::cmd_frost_network_group_create(
                out,
                path,
                &name,
                threshold,
                participants,
                &relay,
                &participant_subkey,
                publish,
            )
        }
        FrostNetworkCommands::NoncePrecommit {
            group,
            relay,
            hardware,
            count,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_nonce_precommit(
                &group, relay, &hardware, count,
            )
        }
        FrostNetworkCommands::HealthCheck {
            group,
            relay,
            share,
            timeout,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_health_check(
                out, path, &group, relay, share, timeout,
            )
        }
        FrostNetworkCommands::OprfUnlock {
            group,
            relay,
            share,
            volume_id,
            epoch,
            share_file,
            tpm_tcti,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_oprf_unlock(
                out,
                path,
                &group,
                relay,
                share,
                &volume_id,
                epoch,
                &share_file,
                tpm_tcti.as_deref(),
            )
        }
        FrostNetworkCommands::OprfProvision {
            group,
            relay,
            share,
            volume_id,
            epoch,
            threshold,
            total,
            key_out,
            share_out,
            tpm_tcti,
        } => {
            let relay = relay.as_deref().unwrap_or(default_relay);
            commands::frost_network::cmd_frost_network_oprf_provision(
                out,
                path,
                &group,
                relay,
                share,
                &volume_id,
                epoch,
                threshold,
                total,
                &key_out,
                &share_out,
                tpm_tcti.as_deref(),
            )
        }
    }
}

fn dispatch_frost_hardware(
    out: &Output,
    path: &std::path::Path,
    command: FrostHardwareCommands,
) -> Result<()> {
    match command {
        FrostHardwareCommands::Ping { device } => {
            commands::frost_hardware::cmd_frost_hardware_ping(out, &device)
        }
        FrostHardwareCommands::List { device } => {
            commands::frost_hardware::cmd_frost_hardware_list(out, device.as_deref())
        }
        FrostHardwareCommands::Import {
            device,
            group,
            share,
        } => commands::frost_hardware::cmd_frost_hardware_import(out, path, &device, &group, share),
        FrostHardwareCommands::Delete { device, group } => {
            commands::frost_hardware::cmd_frost_hardware_delete(out, &device, &group)
        }
        FrostHardwareCommands::Sign {
            device,
            group,
            session_id,
            signing_package,
            share,
        } => commands::frost_hardware::cmd_frost_hardware_sign(
            out,
            path,
            &device,
            &group,
            &session_id,
            &signing_package,
            share,
        ),
        FrostHardwareCommands::Export {
            device,
            group,
            output,
        } => commands::frost_hardware::cmd_frost_hardware_export(
            out,
            &device,
            &group,
            output.as_deref(),
        ),
    }
}

fn dispatch_bitcoin(out: &Output, path: &std::path::Path, command: BitcoinCommands) -> Result<()> {
    match command {
        BitcoinCommands::Address {
            key,
            count,
            network,
        } => commands::bitcoin::cmd_bitcoin_address(out, path, &key, count, &network),
        BitcoinCommands::Descriptor {
            key,
            account,
            network,
        } => commands::bitcoin::cmd_bitcoin_descriptor(out, path, &key, account, &network),
        BitcoinCommands::Sign {
            key,
            psbt,
            output,
            network,
            yes,
        } => commands::bitcoin::cmd_bitcoin_sign(
            out,
            path,
            &key,
            &psbt,
            output.as_deref(),
            &network,
            yes,
        ),
        BitcoinCommands::Analyze { psbt, network } => {
            commands::bitcoin::cmd_bitcoin_analyze(out, &psbt, &network)
        }
    }
}

fn dispatch_wallet(
    out: &Output,
    path: &std::path::Path,
    cfg: &Config,
    cmd: WalletCommands,
) -> Result<()> {
    match cmd {
        WalletCommands::List => commands::wallet::cmd_wallet_list(out, path),
        WalletCommands::Show { group } => commands::wallet::cmd_wallet_show(out, path, &group),
        WalletCommands::Export { group, format } => {
            commands::wallet::cmd_wallet_export(out, path, &group, &format)
        }
        WalletCommands::Descriptor {
            group,
            network,
            allow_address_reuse,
            legacy_chaincode,
        } => commands::wallet::cmd_wallet_descriptor(
            out,
            path,
            &group,
            &network,
            allow_address_reuse,
            legacy_chaincode,
        ),
        WalletCommands::Delete { group } => commands::wallet::cmd_wallet_delete(out, path, &group),
        WalletCommands::AnnounceKeys {
            group,
            relay,
            share,
            xpub,
        } => {
            let relay = relay.as_deref().unwrap_or_else(|| cfg.default_relay());
            commands::wallet::cmd_wallet_announce_keys(out, path, &group, relay, share, &xpub)
        }
        WalletCommands::Propose {
            group,
            network,
            relay,
            share,
            recovery,
            timeout,
            force,
            replacing_version,
        } => {
            let relay = relay.as_deref().unwrap_or_else(|| cfg.default_relay());
            commands::wallet::cmd_wallet_propose(
                out,
                path,
                &group,
                &network,
                relay,
                share,
                &recovery,
                timeout,
                force,
                replacing_version,
            )
        }
        WalletCommands::Register {
            group,
            device,
            name,
            show_token,
            kind,
            fingerprint,
            firmware_version,
        } => commands::wallet::cmd_wallet_register(
            out,
            path,
            &group,
            &device,
            name.as_deref(),
            show_token,
            kind.as_deref(),
            fingerprint.as_deref(),
            firmware_version.as_deref(),
        ),
        WalletCommands::Registrations { group, show_token } => {
            commands::wallet::cmd_wallet_registrations(out, path, &group, show_token)
        }
        WalletCommands::Sign {
            group,
            psbt,
            output,
            local,
            share,
            relay,
            timeout,
            any_network,
            yes,
        } => {
            let relay = relay.as_deref().unwrap_or_else(|| cfg.default_relay());
            commands::wallet::cmd_wallet_sign(
                out,
                path,
                &group,
                &psbt,
                output.as_deref(),
                local,
                share,
                relay,
                timeout,
                any_network,
                yes,
            )
        }
        WalletCommands::SignMessage {
            group,
            address,
            message,
            yes,
        } => commands::wallet::cmd_wallet_sign_message(out, path, &group, &address, &message, yes),
        WalletCommands::Spend {
            group,
            recovery_tier,
            psbt_file,
            fee,
            threshold,
            signer_share,
            signer_fingerprint,
            share,
            relay,
            timeout,
        } => {
            let relay = relay.as_deref().unwrap_or_else(|| cfg.default_relay());
            commands::wallet::cmd_wallet_spend(
                out,
                path,
                &group,
                recovery_tier,
                &psbt_file,
                fee,
                threshold,
                &signer_share,
                &signer_fingerprint,
                share,
                relay,
                timeout,
            )
        }
        WalletCommands::ApprovePsbt {
            group,
            session,
            signer_bunker,
            share,
            relay,
            timeout,
        } => {
            let relay = relay.as_deref().unwrap_or_else(|| cfg.default_relay());
            commands::wallet::cmd_wallet_approve_psbt(
                out,
                path,
                &group,
                &session,
                &signer_bunker,
                share,
                relay,
                timeout,
            )
        }
    }
}

fn dispatch_enclave(out: &Output, path: &std::path::Path, command: EnclaveCommands) -> Result<()> {
    match command {
        EnclaveCommands::Status { cid, local } => {
            commands::enclave::cmd_enclave_status(out, cid, local)
        }
        EnclaveCommands::Verify {
            cid,
            pcr0,
            pcr1,
            pcr2,
            local,
            insecure_no_pcrs,
        } => commands::enclave::cmd_enclave_verify(
            out,
            cid,
            pcr0.as_deref(),
            pcr1.as_deref(),
            pcr2.as_deref(),
            local,
            insecure_no_pcrs,
        ),
        EnclaveCommands::GenerateKey { name, cid, local } => {
            commands::enclave::cmd_enclave_generate_key(out, &name, cid, local)
        }
        EnclaveCommands::Sign {
            key,
            message,
            cid,
            local,
        } => commands::enclave::cmd_enclave_sign(out, &key, &message, cid, local),
        EnclaveCommands::ImportKey {
            name,
            from_vault,
            cid,
            local,
        } => commands::enclave::cmd_enclave_import_key(
            out,
            path,
            &name,
            from_vault.as_deref(),
            cid,
            local,
        ),
    }
}

fn dispatch_config(out: &Output, cfg: &Config, command: ConfigCommands) -> Result<()> {
    match command {
        ConfigCommands::Show => {
            let path = Config::default_path()?;
            out.header("Configuration");
            out.field("Config file", &path.display().to_string());
            out.field("Exists", &path.exists().to_string());
            out.newline();
            let vault_path_str = match cfg.vault_path() {
                Ok(p) => p.display().to_string(),
                Err(e) => format!("(error: {e})"),
            };
            out.field("vault_path", &vault_path_str);
            out.field("argon2_profile", &cfg.argon2_profile.to_string());
            out.field("log_level", &cfg.log_level.to_string());
            let relays = if cfg.relays.is_empty() {
                "(default: wss://bucket.coracle.social)".to_string()
            } else {
                cfg.relays.join(", ")
            };
            out.field("relays", &relays);
            out.field("timeout", &format!("{}s", cfg.timeout_secs()));
            Ok(())
        }
        ConfigCommands::Path => {
            let path = Config::default_path()?;
            out.info(&path.display().to_string());
            Ok(())
        }
        ConfigCommands::Init => {
            use keep_core::error::KeepError;
            use std::io::Write;

            let path = Config::default_path()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    KeepError::StorageErr(keep_core::error::StorageError::io(format!(
                        "create directory: {e}"
                    )))
                })?;
            }

            let mut file = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    out.warn(&format!("Config file already exists: {}", path.display()));
                    return Ok(());
                }
                Err(e) => {
                    return Err(KeepError::StorageErr(keep_core::error::StorageError::io(
                        format!("create config: {e}"),
                    )));
                }
            };

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(
                    |e| {
                        KeepError::StorageErr(keep_core::error::StorageError::io(format!(
                            "set permissions: {e}"
                        )))
                    },
                )?;
            }

            let example = include_str!("../contrib/config.toml.example");
            file.write_all(example.as_bytes()).map_err(|e| {
                KeepError::StorageErr(keep_core::error::StorageError::io(format!(
                    "write config: {e}"
                )))
            })?;

            out.success(&format!("Created config file: {}", path.display()));
            Ok(())
        }
    }
}
