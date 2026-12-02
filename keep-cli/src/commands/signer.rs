// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
//! `keep signer`: the external signer protocol Bitcoin Knots and Core run with
//! `-signer=<command>`, answering for one FROST group's stored wallet. Replies
//! go to standard output as JSON; everything else goes to standard error.

use std::io::Read;
use std::path::Path;

use secrecy::SecretString;
use serde_json::json;
use zeroize::Zeroizing;

use keep_bitcoin::bitcoin::{Network, Psbt};
use keep_core::error::{KeepError, Result};
use keep_core::wallet::WalletDescriptor;
use keep_core::Keep;

use crate::cli::{SignerArgs, SignerCommands};
use crate::output::Output;

use super::get_password;
use super::wallet::{open_unlocked, parse_group_id, sign_group_psbt};

const MAX_SIGNTX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PASSWORD_FILE_BYTES: u64 = 4096;

pub fn cmd_signer(out: &Output, path: &Path, args: &SignerArgs, relay: &str) -> Result<()> {
    let group = parse_group_id(&args.group)?;
    let reply = match (&args.command, args.stdin) {
        (Some(SignerCommands::Enumerate), false) => {
            let (_, wallet) = stored_wallet(out, path, args, &group)?;
            json!([{ "fingerprint": fingerprint(&wallet)?, "model": "keep FROST" }])
        }
        (Some(SignerCommands::Getdescriptors { account }), false) => {
            if *account != 0 {
                return Err(KeepError::InvalidInput(format!(
                    "a FROST group has one wallet, account 0, not account {account}"
                )));
            }
            let (_, wallet) = stored_wallet(out, path, args, &group)?;
            check_node(args, &wallet)?;
            json!({
                "receive": [wallet.external_descriptor],
                "internal": [wallet.internal_descriptor],
            })
        }
        (Some(SignerCommands::Displayaddress { .. }), false) => {
            return Err(KeepError::InvalidInput(
                "keep signer has no display to show an address on".into(),
            ))
        }
        (None, true) => {
            let psbt = read_signtx(std::io::stdin().lock())?;
            let (keep, wallet) = stored_wallet(out, path, args, &group)?;
            check_node(args, &wallet)?;
            let (psbt, _) = sign_group_psbt(
                out,
                path,
                keep,
                group,
                psbt,
                false,
                args.share,
                relay,
                args.timeout,
                args.any_network,
                true,
            )?;
            json!({ "psbt": keep_bitcoin::psbt::serialize_psbt_base64(&psbt) })
        }
        _ => {
            return Err(KeepError::InvalidInput(
                "expected enumerate, getdescriptors, displayaddress, or --stdin with signtx".into(),
            ))
        }
    };
    println!("{reply}");
    Ok(())
}

/// The unlocked vault and the group's latest wallet descriptor.
fn stored_wallet(
    out: &Output,
    path: &Path,
    args: &SignerArgs,
    group: &[u8; 32],
) -> Result<(Keep, WalletDescriptor)> {
    let keep = open_unlocked(out, path, || match &args.password_file {
        Some(file) => read_password_file(file, path),
        None => get_password("Enter password"),
    })?;
    let wallet = keep
        .get_wallet_descriptor(group)?
        .ok_or_else(|| KeepError::KeyNotFound("no wallet descriptor for this group".into()))?;
    Ok((keep, wallet))
}

/// The vault password from a regular file that only the vault's owner can read
/// or write, without its trailing newline. On platforms other than Unix the
/// file's owner and mode are not checked.
fn read_password_file(path: &Path, vault: &Path) -> Result<SecretString> {
    let fail =
        |m: String| KeepError::InvalidInput(format!("password file {}: {m}", path.display()));
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    // Never through a symlink, and without blocking on a FIFO put in its place.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = opts.open(path).map_err(|e| {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            fail("is a symlink; pass the path of the file itself".into())
        } else {
            fail(e.to_string())
        }
    })?;
    let meta = file.metadata().map_err(|e| fail(e.to_string()))?;
    if !meta.is_file() {
        return Err(fail("must be a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(vault)
            .map_err(|e| fail(format!("vault {}: {e}", vault.display())))?
            .uid();
        if meta.uid() != owner {
            return Err(fail(format!(
                "is owned by uid {}, not uid {owner}, which owns the vault",
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(fail(format!(
                "has mode {mode:o}; it must be readable by its owner alone (chmod 600)"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = vault;
    // One allocation, so no unwiped copy of the password is freed as it grows.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_FILE_BYTES as usize + 1));
    file.take(MAX_PASSWORD_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(e.to_string()))?;
    if bytes.len() as u64 > MAX_PASSWORD_FILE_BYTES {
        return Err(fail("is too large to hold a password".into()));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| fail("is not UTF-8".into()))?;
    let password = text.strip_suffix('\n').unwrap_or(text);
    let password = password.strip_suffix('\r').unwrap_or(password);
    if password.is_empty() {
        return Err(fail("is empty".into()));
    }
    Ok(SecretString::from(password.to_string()))
}

fn fingerprint(wallet: &WalletDescriptor) -> Result<String> {
    keep_bitcoin::key_path_fingerprint(&wallet.external_descriptor)
        .map(|fp| fp.to_string())
        .map_err(|e| KeepError::Runtime(format!("stored wallet descriptor: {e}")))
}

/// Refuses a request for another signer or another chain than this wallet's.
fn check_node(args: &SignerArgs, wallet: &WalletDescriptor) -> Result<()> {
    if let Some(asked) = &args.fingerprint {
        let ours = fingerprint(wallet)?;
        if !asked.eq_ignore_ascii_case(&ours) {
            return Err(KeepError::InvalidInput(format!(
                "this group's fingerprint is {ours}, not {asked}"
            )));
        }
    }
    if let Some(chain) = &args.chain {
        let node = Network::from_core_arg(chain)
            .map_err(|_| KeepError::InvalidNetwork(format!("unknown chain '{chain}'")))?;
        let ours = super::bitcoin::parse_network(&wallet.network)?;
        if node != ours {
            return Err(KeepError::InvalidNetwork(format!(
                "the node is on {node}, but this group's wallet is on {ours}"
            )));
        }
    }
    Ok(())
}

fn read_signtx(input: impl Read) -> Result<Psbt> {
    let mut line = String::new();
    input
        .take(MAX_SIGNTX_BYTES + 1)
        .read_to_string(&mut line)
        .map_err(|e| KeepError::InvalidInput(format!("read standard input: {e}")))?;
    if line.len() as u64 > MAX_SIGNTX_BYTES {
        return Err(KeepError::InvalidInput(
            "signtx request is too large".into(),
        ));
    }
    let encoded = line
        .trim()
        .strip_prefix("signtx ")
        .ok_or_else(|| KeepError::InvalidInput("expected `signtx <base64 PSBT>`".into()))?;
    keep_bitcoin::psbt::parse_psbt_base64(encoded.trim())
        .map_err(|e| KeepError::InvalidInput(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn password_file(contents: &[u8], mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("password");
        std::fs::write(&file, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let _ = mode;
        (dir, file)
    }

    #[test]
    fn read_password_file_strips_one_trailing_newline() {
        let (_dir, file) = password_file(b"hunter2 \n", 0o600);
        assert_eq!(
            read_password_file(&file, file.parent().unwrap())
                .unwrap()
                .expose_secret(),
            "hunter2 "
        );
        let (_dir, file) = password_file(b"pw\r\n", 0o400);
        assert_eq!(
            read_password_file(&file, file.parent().unwrap())
                .unwrap()
                .expose_secret(),
            "pw"
        );
    }

    #[test]
    fn read_password_file_refuses_empty_and_oversized_files() {
        let (_dir, file) = password_file(b"\n", 0o600);
        assert!(read_password_file(&file, file.parent().unwrap()).is_err());
        let (_dir, file) = password_file(&[b'a'; 4097], 0o600);
        assert!(read_password_file(&file, file.parent().unwrap()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_password_file_refuses_a_file_others_can_reach() {
        for mode in [0o640, 0o604, 0o620, 0o602] {
            let (_dir, file) = password_file(b"pw", mode);
            let err = read_password_file(&file, file.parent().unwrap()).unwrap_err();
            assert!(err.to_string().contains("chmod 600"), "{mode:o}: {err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_password_file_refuses_a_fifo_without_blocking() {
        let dir = tempfile::TempDir::new().unwrap();
        let fifo = dir.path().join("password");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let err = read_password_file(&fifo, dir.path()).unwrap_err();
        assert!(err.to_string().contains("regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn read_password_file_refuses_a_symlink() {
        let (dir, file) = password_file(b"pw", 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let err = read_password_file(&link, dir.path()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn read_signtx_refuses_other_commands_and_bad_psbts() {
        assert!(read_signtx("getdescriptors".as_bytes()).is_err());
        assert!(read_signtx("signtx notbase64".as_bytes()).is_err());
        assert!(read_signtx("".as_bytes()).is_err());
    }

    #[test]
    fn read_signtx_refuses_an_oversized_request() {
        let big = format!("signtx {}", "A".repeat(MAX_SIGNTX_BYTES as usize));
        let err = read_signtx(big.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }
}
