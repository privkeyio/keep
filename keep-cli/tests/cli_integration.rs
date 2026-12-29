mod common;

use common::{
    frost_wallet_psbt, group_chaincode, npub_in, read_psbt, signed_key_path_inputs, write_psbt,
};
use sha2::Digest;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TEST_PASSWORD: &str = "testpass123";
const TEST_HIDDEN_PASSWORD: &str = "hiddenpass456";

fn keep_binary() -> Option<PathBuf> {
    let mut path = std::env::current_exe().ok()?;
    path.pop();
    path.pop();
    path.push("keep");
    if path.exists() {
        return Some(path);
    }
    path.pop();
    path.push("debug");
    path.push("keep");
    if path.exists() {
        return Some(path);
    }
    path.pop();
    path.pop();
    path.push("release");
    path.push("keep");
    if path.exists() {
        return Some(path);
    }
    None
}

macro_rules! require_binary {
    () => {
        match keep_binary() {
            Some(p) => p,
            None => {
                eprintln!("SKIPPED: keep binary not found (build with: cargo build -p keep-cli --features testing)");
                return;
            }
        }
    };
}

struct KeepCmd {
    cmd: Command,
}

impl KeepCmd {
    fn new(binary: &Path) -> Self {
        let mut cmd = Command::new(binary);
        cmd.env("KEEP_PASSWORD", TEST_PASSWORD);
        cmd.env("KEEP_YES", "1");
        Self { cmd }
    }

    fn path(mut self, path: &Path) -> Self {
        self.cmd.arg("--path").arg(path);
        self
    }

    fn hidden(mut self) -> Self {
        self.cmd.arg("--hidden");
        self.cmd.env("KEEP_HIDDEN_PASSWORD", TEST_HIDDEN_PASSWORD);
        self
    }

    fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.cmd.args(args);
        self
    }

    fn env(mut self, key: &str, val: &str) -> Self {
        self.cmd.env(key, val);
        self
    }

    fn run(mut self) -> Output {
        // Pin stdin to /dev/null so it is deterministically NOT a TTY rather
        // than inheriting the parent's (a TTY under interactive `cargo test`).
        // The export gate also refuses on its automation-env branch because
        // `KeepCmd::new` always sets KEEP_YES, but pinning stdin keeps the gate
        // independent of the ambient terminal regardless.
        self.cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = self.cmd.spawn().expect("failed to spawn");
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return child.wait_with_output().expect("failed to wait"),
                Ok(None) if start.elapsed() > Duration::from_secs(60) => {
                    child.kill().ok();
                    panic!("command timed out after 60 seconds");
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => panic!("error waiting for child: {e}"),
            }
        }
    }
}

fn assert_success(output: &Output) {
    if output.status.success() {
        return;
    }
    eprintln!("STDOUT: {}", String::from_utf8_lossy(&output.stdout));
    eprintln!("STDERR: {}", String::from_utf8_lossy(&output.stderr));
    panic!("command failed with status: {:?}", output.status);
}

fn assert_failure(output: &Output) {
    assert!(
        !output.status.success(),
        "expected command to fail but it succeeded"
    );
}

fn output_contains(output: &Output, needle: &str) -> bool {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    stdout.contains(needle) || stderr.contains(needle)
}

fn assert_interactive_refusal(output: &Output) {
    assert_failure(output);
    assert!(output_contains(output, "interactive-only"));
    assert!(output_contains(output, "#467"));
}

#[test]
fn test_init_generate_list_export_workflow() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("test-vault");

    let output = KeepCmd::new(&bin).path(&vault).args(["init"]).run();
    assert_success(&output);
    assert!(output_contains(&output, "Keep created"));

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args(["generate", "--name", "testkey"])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "Generated new key"));
    assert!(output_contains(&output, "testkey"));

    let output = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&output);
    assert!(output_contains(&output, "testkey"));
    assert!(output_contains(&output, "Nostr"));

    // `export` is interactive-only by design (#467): no TTY in this test
    // harness means the command must refuse rather than print an nsec.
    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args(["export", "--name", "testkey"])
        .run();
    assert_interactive_refusal(&output);
}

/// The #467 gate must fire BEFORE the vault is opened. Pointed at a vault that
/// was never created, the command must refuse with the interactive-only policy
/// error rather than a not-found error, proving the gate short-circuits ahead
/// of `Keep::open`. Both the regular and `--hidden` dispatch arms share the
/// single gate at the top of `cmd_export`, so both are pinned here.
#[test]
fn test_export_refuses_before_touching_vault() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let nonexistent = dir.path().join("never-created-vault");

    let output = KeepCmd::new(&bin)
        .path(&nonexistent)
        .args(["export", "--name", "irrelevant"])
        .run();
    assert_interactive_refusal(&output);

    let output = KeepCmd::new(&bin)
        .hidden()
        .path(&nonexistent)
        .args(["export", "--name", "irrelevant"])
        .run();
    assert_interactive_refusal(&output);
}

#[test]
fn test_multiple_keys() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("multi-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    for name in ["key1", "key2", "key3"] {
        let output = KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", name])
            .run();
        assert_success(&output);
    }

    let output = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&output);
    assert!(output_contains(&output, "key1"));
    assert!(output_contains(&output, "key2"));
    assert!(output_contains(&output, "key3"));
    assert!(output_contains(&output, "3 key(s)"));
}

#[test]
fn test_delete_key() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("delete-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "todelete"])
            .run(),
    );

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args(["delete", "--name", "todelete"])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "Deleted key"));

    let output = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&output);
    assert!(!output_contains(&output, "todelete"));
    assert!(output_contains(&output, "No keys found"));
}

/// `export` is interactive-only by design (#467), so the original
/// generate -> export -> import -> list roundtrip via the CLI is no longer
/// possible non-interactively. This test now covers the import half against
/// a fixed test nsec (the export half is asserted to REFUSE in
/// `test_init_generate_list_export_workflow`).
#[test]
fn test_import_nsec_into_fresh_vault() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("import-vault");

    // Deterministic test nsec - never used for anything real. Generated once
    // and pinned so the test is hermetic.
    const TEST_NSEC: &str = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .env("KEEP_NSEC", TEST_NSEC)
        .args(["import", "--name", "imported"])
        .run();
    assert_success(&output);

    let output = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&output);
    assert!(output_contains(&output, "imported"));
}

#[test]
fn test_frost_generate_list_sign() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "testgroup",
        ])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "Generated FROST key group"));
    assert!(output_contains(&output, "2-of-3"));

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args(["frost", "list"])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "testgroup"));
    assert!(output_contains(&output, "3 share(s)"));

    let msg_hex = hex::encode(sha2::Sha256::digest(b"test message"));
    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "sign",
            "--message",
            &msg_hex,
            "--group",
            "testgroup",
        ])
        .run();
    assert_success(&output);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|l| l.len() == 128 && l.chars().all(|c| c.is_ascii_hexdigit())),
        "expected 64-byte hex signature in output"
    );
}

#[test]
fn test_hidden_volume_workflow() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("hidden-vault");

    let output = KeepCmd::new(&bin)
        .hidden()
        .path(&vault)
        .args(["init", "--size", "1"])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "Keep created"));

    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "outerkey"])
            .run(),
    );

    let output = KeepCmd::new(&bin)
        .hidden()
        .path(&vault)
        .args(["generate", "--name", "hiddenkey"])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "hidden volume"));

    let output = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&output);
    assert!(output_contains(&output, "outerkey"));
    assert!(!output_contains(&output, "hiddenkey"));

    let output = KeepCmd::new(&bin)
        .hidden()
        .path(&vault)
        .args(["list"])
        .run();
    assert_success(&output);
    assert!(output_contains(&output, "hiddenkey"));
    assert!(!output_contains(&output, "outerkey"));
}

#[test]
fn test_wrong_password_fails() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("wrongpw-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "mykey"])
            .run(),
    );

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .env("KEEP_PASSWORD", "wrongpassword")
        .args(["list"])
        .run();
    assert_failure(&output);
}

#[test]
fn test_missing_vault_fails() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let nonexistent = dir.path().join("does-not-exist");

    assert_failure(&KeepCmd::new(&bin).path(&nonexistent).args(["list"]).run());
}

// Note: there is no `test_export_nonexistent_key_fails` here. `export` is now
// interactive-only (#467) and this harness is always non-interactive
// (KEEP_YES set, stdin pinned to null), so the gate refuses before the key
// lookup is ever reached. The nonexistent-key path is unreachable via the CLI
// non-interactively; the gate behavior itself is covered by
// `test_export_refuses_before_touching_vault`.

#[test]
fn test_delete_nonexistent_key_fails() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("nodelete-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_failure(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["delete", "--name", "nonexistent"])
            .run(),
    );
}

#[test]
fn test_short_password_fails() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("shortpw-vault");

    let output = KeepCmd::new(&bin)
        .path(&vault)
        .env("KEEP_PASSWORD", "short")
        .args(["init"])
        .run();
    assert_failure(&output);
    assert!(output_contains(&output, "8 characters"));
}

#[test]
fn test_version_flag() {
    let bin = require_binary!();
    let output = Command::new(&bin)
        .arg("--version")
        .output()
        .expect("failed to run");
    assert_success(&output);
    assert!(output_contains(&output, "keep"));
}

#[test]
fn test_help_flag() {
    let bin = require_binary!();
    let output = Command::new(&bin)
        .arg("--help")
        .output()
        .expect("failed to run");
    assert_success(&output);
    assert!(output_contains(&output, "Sovereign key management"));
}

// === #440: `frost sign` non-interactive coverage ===
//
// The existing `test_frost_generate_list_sign` only checks the signature is
// 64 hex bytes. These tests:
//
// 1. Pin that the produced signature actually VERIFIES against the group
//    pubkey under BIP-340. The existing test would still pass if a regression
//    emitted any garbage 64-byte hex value; this one wouldn't.
// 2. Pin that a malformed message hex is refused with a clean error rather
//    than panicking or silently signing nonsense bytes.
// 3. Pin that an unknown group identifier surfaces a clean "not found"
//    rather than an obscure failure downstream.

/// Extract a 64-byte hex signature line from `frost sign` stdout.
fn extract_signature_hex(output: &Output) -> [u8; 64] {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let sig_hex = stdout
        .lines()
        .find(|l| l.len() == 128 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_else(|| {
            panic!(
                "no 128-char hex line in stdout:\n{stdout}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let bytes = hex::decode(sig_hex).expect("decode signature hex");
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes);
    sig
}

#[test]
fn test_frost_sign_signature_verifies_against_group_pubkey() {
    use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
    use keep_core::Keep;

    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("verify-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let gen_output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "verifygroup",
        ])
        .run();
    assert_success(&gen_output);

    // Read the actual group pubkey out of the vault. The CLI `frost list`
    // truncates the npub for display, so we can't parse it back; in-process
    // access via `keep_core::Keep` is exact.
    let group_pubkey: [u8; 32] = {
        let mut keep = Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let shares = keep.frost_list_shares().unwrap();
        let share = shares
            .iter()
            .find(|s| s.metadata.name == "verifygroup")
            .expect("verifygroup share must exist after generate");
        share.metadata.group_pubkey
    };

    let message_digest: [u8; 32] = sha2::Sha256::digest(b"verifiable signing payload").into();
    let msg_hex = hex::encode(message_digest);

    let sign_output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "sign",
            "--message",
            &msg_hex,
            "--group",
            "verifygroup",
        ])
        .run();
    assert_success(&sign_output);

    let sig_bytes = extract_signature_hex(&sign_output);
    let signature = schnorr::Signature::from_slice(&sig_bytes).expect("valid schnorr signature");
    let msg = Message::from_digest(message_digest);
    let xonly =
        XOnlyPublicKey::from_slice(&group_pubkey).expect("group pubkey is a valid x-only point");
    let secp = Secp256k1::verification_only();
    secp.verify_schnorr(&signature, &msg, &xonly).expect(
        "`frost sign` output MUST verify against the group pubkey \
         via BIP-340 schnorr",
    );

    let sig_hex = hex::encode(sig_bytes);
    let verify = |message: &str| {
        KeepCmd::new(&bin)
            .args([
                "frost",
                "verify",
                "--group",
                &hex::encode(group_pubkey),
                "--message",
                message,
                "--signature",
                &sig_hex,
            ])
            .run()
    };
    assert_success(&verify(&msg_hex));
    let other: [u8; 32] = sha2::Sha256::digest(b"another payload").into();
    assert!(!verify(&hex::encode(other)).status.success());
}

#[test]
fn test_frost_sign_rejects_malformed_message_hex() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("bad-hex-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    // `--message` hex is decoded before the vault is opened or any group is
    // resolved, so no frost share setup is needed: odd-length / non-hex input
    // must be refused cleanly regardless of group state.
    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "sign",
            "--message",
            "ZZZ-not-hex",
            "--group",
            "badhex",
        ])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "invalid message hex"),
        "malformed hex must surface a clean error, got:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_frost_network_sign_rejects_malformed_message_hex() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("bad-hex-network-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    // Decoded before the vault, the group or the relay is touched.
    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "network",
            "sign",
            "--group",
            "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmhxue69uhkummn",
            "--message",
            "hello",
            "--relay",
            "wss://relay.invalid",
        ])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "invalid message hex"),
        "text must be refused as hex, got:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_frost_network_sign_checks_warden_before_hardware() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("warden-hardware-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    // Without the warden feature the policy check cannot run, so the command
    // must stop before reaching the device rather than skip the policy.
    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "network",
            "sign",
            "--group",
            "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmhxue69uhkummn",
            "--message",
            "00",
            "--relay",
            "wss://relay.invalid",
            "--hardware",
            "/dev/keep-nonexistent-device",
            "--warden-url",
            "http://127.0.0.1:9",
        ])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "Warden support not compiled"),
        "the policy check must come before the hardware path, got:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_frost_sign_rejects_unknown_group() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("no-group-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    // No frost share generated; the lookup must fail cleanly rather than
    // panic or sign with a random share.
    let msg_hex = hex::encode(sha2::Sha256::digest(b"x"));
    let output = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "sign",
            "--message",
            &msg_hex,
            "--group",
            "nosuchgroup",
        ])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "No group found"),
        "unknown group must surface a clean 'not found' error, got:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// === #433: WDC CLI pre-vault validation coverage ===
//
// `wallet propose` validates `--timeout` and `--network` BEFORE opening the
// vault, so these tests don't need a real frost share to pin the gates.
// They use a temp path that does NOT have a vault, plus any-string args for
// the other required parameters: the validation fires before any of those
// are dereferenced.
//
// Each input is one of the boundary cases documented in #418's smoke notes;
// pinning them here makes a future regression on the rejection error
// surface fail in CI instead of in the next round of manual testing.

fn propose_cmd(bin: &Path, path: &Path) -> KeepCmd {
    KeepCmd::new(bin).path(path).args([
        "wallet",
        "propose",
        "--group",
        // any-string: validation fires before group_pubkey decoding.
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--relay",
        "wss://relay.example.com",
        "--recovery",
        "2of3@6mo",
    ])
}

#[test]
fn test_wallet_propose_rejects_zero_timeout() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("vault");

    let output = propose_cmd(&bin, &vault)
        .args(["--network", "signet", "--timeout", "0"])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "timeout must be between"),
        "expected timeout boundary error, got: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_wallet_propose_rejects_oversize_timeout() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("vault");

    let output = propose_cmd(&bin, &vault)
        .args(["--network", "signet", "--timeout", "86401"])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "timeout must be between"),
        "expected timeout boundary error"
    );
}

#[test]
fn test_wallet_propose_rejects_unknown_network() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("vault");

    let output = propose_cmd(&bin, &vault)
        .args(["--network", "fakenet"])
        .run();
    assert_failure(&output);
    assert!(
        output_contains(&output, "Invalid network"),
        "expected unknown-network rejection, got: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_wallet_propose_accepts_every_canonical_network() {
    // Mirror of `parse_network`'s positive cases (#428) so the wallet-propose
    // surface gates them the same way as the bitcoin subcommands. We expect
    // the network check to PASS and the command to fail later on vault open,
    // proving the early `Invalid network` gate let the input through.
    let bin = require_binary!();

    for network in ["bitcoin", "testnet", "signet", "regtest"] {
        let dir = TempDir::new().unwrap();
        let vault = dir.path().join("vault");

        let output = propose_cmd(&bin, &vault).args(["--network", network]).run();
        assert_failure(&output); // vault doesn't exist
                                 // The failure MUST NOT be on the network check; it must surface from
                                 // a later step (vault open / missing file).
        assert!(
            !output_contains(&output, "Invalid network"),
            "network {network:?} must pass the early validation gate"
        );
    }
}

// -----------------------------------------------------------------------------
// #434 Area 3: backup / restore round-trip (vault data-integrity safety net)
//
// With KEEP_PASSWORD set by the harness, both the vault unlock AND the backup
// passphrase (and, on restore, the new vault password) are non-interactive, so
// the whole round trip runs unattended. `restore` takes the backup file
// positionally and a mandatory `--target` (a NEW path it refuses to overwrite).
// -----------------------------------------------------------------------------

/// A full-vault backup restored into a fresh path preserves every stored key.
#[test]
fn test_backup_restore_round_trip_preserves_keys() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("src-vault");
    let backup = dir.path().join("vault.kbak");
    let restored = dir.path().join("restored-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "alpha"])
            .run(),
    );
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "beta"])
            .run(),
    );

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["backup", "--output", backup.to_str().unwrap()])
        .run();
    assert_success(&out);
    assert!(backup.exists(), "backup file must be written");

    let out = KeepCmd::new(&bin)
        .args([
            "restore",
            backup.to_str().unwrap(),
            "--target",
            restored.to_str().unwrap(),
        ])
        .run();
    assert_success(&out);

    let out = KeepCmd::new(&bin).path(&restored).args(["list"]).run();
    assert_success(&out);
    assert!(output_contains(&out, "alpha"));
    assert!(output_contains(&out, "beta"));
}

/// A restored vault's FROST group still produces a valid BIP-340 signature,
/// proving the key package (not just metadata) survived the round trip.
#[test]
fn test_backup_restore_preserves_frost_group_signing() {
    use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
    use keep_core::Keep;

    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("src-vault");
    let backup = dir.path().join("vault.kbak");
    let restored = dir.path().join("restored-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "frost",
                "generate",
                "--threshold",
                "2",
                "--shares",
                "3",
                "--name",
                "grp",
            ])
            .run(),
    );
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["backup", "--output", backup.to_str().unwrap()])
            .run(),
    );
    assert_success(
        &KeepCmd::new(&bin)
            .args([
                "restore",
                backup.to_str().unwrap(),
                "--target",
                restored.to_str().unwrap(),
            ])
            .run(),
    );

    // Read the group pubkey from the RESTORED vault (the display npub is truncated).
    let group_pubkey: [u8; 32] = {
        let mut keep = Keep::open(&restored).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let shares = keep.frost_list_shares().unwrap();
        shares
            .iter()
            .find(|s| s.metadata.name == "grp")
            .expect("group must survive restore")
            .metadata
            .group_pubkey
    };

    let digest: [u8; 32] = sha2::Sha256::digest(b"restored group signing payload").into();
    let msg_hex = hex::encode(digest);
    let sign_out = KeepCmd::new(&bin)
        .path(&restored)
        .args(["frost", "sign", "--message", &msg_hex, "--group", "grp"])
        .run();
    assert_success(&sign_out);

    let sig = extract_signature_hex(&sign_out);
    let signature = schnorr::Signature::from_slice(&sig).expect("valid schnorr signature");
    let msg = Message::from_digest(digest);
    let xonly = XOnlyPublicKey::from_slice(&group_pubkey).expect("group pubkey x-only");
    let secp = Secp256k1::verification_only();
    secp.verify_schnorr(&signature, &msg, &xonly)
        .expect("a restored FROST group's signature MUST verify against the group pubkey");
}

/// `restore` refuses to write over an existing path, so it can never clobber a
/// live vault.
#[test]
fn test_restore_refuses_existing_target() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("src-vault");
    let backup = dir.path().join("vault.kbak");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["backup", "--output", backup.to_str().unwrap()])
            .run(),
    );

    // Target = the existing source vault: restore MUST refuse.
    let out = KeepCmd::new(&bin)
        .args([
            "restore",
            backup.to_str().unwrap(),
            "--target",
            vault.to_str().unwrap(),
        ])
        .run();
    assert_failure(&out);
}

/// Restoring with the wrong backup passphrase fails cleanly and leaves no vault.
#[test]
fn test_restore_wrong_passphrase_fails() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("src-vault");
    let backup = dir.path().join("vault.kbak");
    let restored = dir.path().join("restored-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["backup", "--output", backup.to_str().unwrap()])
            .run(),
    );

    // Restore reads the backup passphrase from KEEP_PASSWORD; override it with a
    // wrong (but length-valid) value so failure is at decryption, not validation.
    let out = KeepCmd::new(&bin)
        .env("KEEP_PASSWORD", "wrongpassword123")
        .args([
            "restore",
            backup.to_str().unwrap(),
            "--target",
            restored.to_str().unwrap(),
        ])
        .run();
    assert_failure(&out);
    assert!(
        !restored.exists(),
        "a failed restore must not leave a partial vault"
    );
}

/// A single-byte tamper of the backup's AEAD tag is caught on restore.
#[test]
fn test_restore_rejects_tampered_backup() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("src-vault");
    let backup = dir.path().join("vault.kbak");
    let restored = dir.path().join("restored-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["backup", "--output", backup.to_str().unwrap()])
            .run(),
    );

    // Flip the final byte (inside the AEAD tag) so authentication fails.
    let mut bytes = std::fs::read(&backup).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&backup, &bytes).unwrap();

    let out = KeepCmd::new(&bin)
        .args([
            "restore",
            backup.to_str().unwrap(),
            "--target",
            restored.to_str().unwrap(),
        ])
        .run();
    assert_failure(&out);
    assert!(
        !restored.exists(),
        "a tampered restore must not leave a vault"
    );
}

// -----------------------------------------------------------------------------
// #434 Area 4: rotate-password / rotate-data-key / frost refresh
// (security-critical vault mutations)
// -----------------------------------------------------------------------------

/// Read a named FROST group's pubkey directly from the vault (the display npub
/// is truncated, so parse it in-process).
fn frost_group_pubkey(vault: &Path, name: &str) -> [u8; 32] {
    use keep_core::Keep;
    let mut keep = Keep::open(vault).unwrap();
    keep.unlock(TEST_PASSWORD).unwrap();
    let shares = keep.frost_list_shares().unwrap();
    shares
        .iter()
        .find(|s| s.metadata.name == name)
        .unwrap_or_else(|| panic!("group {name} not found"))
        .metadata
        .group_pubkey
}

/// Assert `frost sign` output is a BIP-340 signature valid for `group_pubkey`
/// over `digest`.
fn assert_frost_sig_verifies(output: &Output, group_pubkey: &[u8; 32], digest: [u8; 32]) {
    use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
    let sig = extract_signature_hex(output);
    let signature = schnorr::Signature::from_slice(&sig).expect("valid schnorr signature");
    let msg = Message::from_digest(digest);
    let xonly = XOnlyPublicKey::from_slice(group_pubkey).expect("group pubkey x-only");
    let secp = Secp256k1::verification_only();
    secp.verify_schnorr(&signature, &msg, &xonly)
        .expect("`frost sign` output MUST verify against the group pubkey via BIP-340");
}

/// Rotating the vault password swaps the unlock credential: the new password
/// unlocks and the old one no longer does.
#[test]
fn test_rotate_password_changes_unlock_credential() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("rot-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    // Old password from KEEP_PASSWORD, new from KEEP_NEW_PASSWORD (KEEP_YES
    // auto-confirms the re-encryption prompt).
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .env("KEEP_NEW_PASSWORD", "newpass456789")
        .args(["rotate-password"])
        .run();
    assert_success(&out);

    // New password unlocks.
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .env("KEEP_PASSWORD", "newpass456789")
            .args(["list"])
            .run(),
    );
    // Old password no longer unlocks.
    assert_failure(&KeepCmd::new(&bin).path(&vault).args(["list"]).run());
}

/// Rotating to an identical password is refused (a no-op rotation), and the
/// original credential keeps working (no partial application).
#[test]
fn test_rotate_password_rejects_identical_password() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("rot-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .env("KEEP_NEW_PASSWORD", TEST_PASSWORD)
        .args(["rotate-password"])
        .run();
    assert_failure(&out);

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["list"]).run());
}

/// Rotating the data key re-encrypts every stored key/share but must not change
/// the FROST group key, and the group must still sign.
#[test]
fn test_rotate_data_key_preserves_frost_signing() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("rdk-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "frost",
                "generate",
                "--threshold",
                "2",
                "--shares",
                "3",
                "--name",
                "grp",
            ])
            .run(),
    );
    let group_pubkey = frost_group_pubkey(&vault, "grp");

    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["rotate-data-key"])
            .run(),
    );

    assert_eq!(
        frost_group_pubkey(&vault, "grp"),
        group_pubkey,
        "data-key rotation must not change the group key"
    );
    let digest: [u8; 32] = sha2::Sha256::digest(b"post-rotation signing payload").into();
    let sign_out = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "sign",
            "--message",
            &hex::encode(digest),
            "--group",
            "grp",
        ])
        .run();
    assert_success(&sign_out);
    assert_frost_sig_verifies(&sign_out, &group_pubkey, digest);
}

/// A proactive `frost refresh` issues new shares but preserves the group key,
/// and the refreshed shares still reconstruct a valid signature.
#[test]
fn test_frost_refresh_preserves_group_signing() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("refresh-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "frost",
                "generate",
                "--threshold",
                "2",
                "--shares",
                "3",
                "--name",
                "grp",
            ])
            .run(),
    );
    let group_pubkey = frost_group_pubkey(&vault, "grp");

    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["frost", "refresh", "--group", "grp"])
            .run(),
    );
    assert_eq!(
        frost_group_pubkey(&vault, "grp"),
        group_pubkey,
        "refresh must preserve the group key"
    );

    let digest: [u8; 32] = sha2::Sha256::digest(b"post-refresh signing payload").into();
    let sign_out = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "sign",
            "--message",
            &hex::encode(digest),
            "--group",
            "grp",
        ])
        .run();
    assert_success(&sign_out);
    assert_frost_sig_verifies(&sign_out, &group_pubkey, digest);
}

// -----------------------------------------------------------------------------
// #434 Area 7: audit verify / stats / retention (tamper-evident audit log)
// -----------------------------------------------------------------------------

/// `audit verify` confirms the hash chain of a genuine, unmodified log.
#[test]
fn test_audit_verify_passes_on_intact_log() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "verified"));
}

/// `audit verify` MUST detect a post-hoc modification of the audit log: the
/// tamper-evidence guarantee. Flipping a single byte breaks either an entry's
/// AEAD tag or the hash chain, and the command exits non-zero.
#[test]
fn test_audit_verify_detects_tampering() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    // Verify passes before tampering.
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["audit", "verify"])
            .run(),
    );

    // Flip a byte inside the encrypted, hash-chained log.
    let log = vault.join("audit.log");
    let mut bytes = std::fs::read(&log).expect("audit log must exist");
    assert!(bytes.len() > 4, "audit log should have content");
    let idx = bytes.len() / 2;
    bytes[idx] ^= 0xff;
    std::fs::write(&log, &bytes).unwrap();

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_failure(&out);
}

/// Overwrite `vault`'s audit log with entries in the format the release
/// before sequence numbers wrote, chained from zero, and remove the record of
/// the log and the freeze epoch from `keep.db`, as that release kept
/// neither; `break_link` breaks the chain at the second entry.
fn write_format1_audit_log(vault: &Path, break_link: bool) {
    use base64::Engine;
    use keep_core::audit::{AuditEntry, AuditEventType};
    use keep_core::Keep;

    let mut keep = Keep::open(vault).unwrap();
    keep.unlock(TEST_PASSWORD).unwrap();
    let key = keep.data_key().unwrap();
    drop(keep);
    let mut out = String::new();
    let mut prev_hash = [0u8; 32];
    for (i, event) in [AuditEventType::VaultUnlock, AuditEventType::VaultLock]
        .into_iter()
        .enumerate()
    {
        let mut entry = AuditEntry::new(event, prev_hash);
        entry.format = 1;
        if break_link && i == 1 {
            entry.prev_hash = [9; 32];
        }
        let entry = entry.finalize();
        prev_hash = entry.hash;
        let mut value = serde_json::to_value(&entry).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("format");
        object.remove("seq");
        let encrypted =
            keep_core::crypto::encrypt(&serde_json::to_vec(&value).unwrap(), &key).unwrap();
        out.push_str(&base64::engine::general_purpose::STANDARD.encode(encrypted.to_bytes()));
        out.push('\n');
    }
    std::fs::write(vault.join("audit.log"), out).unwrap();
    use keep_core::backend::StorageBackend;
    let db = keep_core::backend::RedbBackend::open(&vault.join("keep.db")).unwrap();
    for row in [&b"audit_record"[..], b"agent_freeze_epoch"] {
        db.delete(keep_core::backend::CONFIG_TABLE, row).unwrap();
    }
}

/// A vault whose audit log predates sequence numbers is migrated the next
/// time it opens, and `audit verify` says so and passes.
#[test]
fn test_audit_verify_reports_a_migration() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    write_format1_audit_log(&vault, false);

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "verified"));
    assert!(output_contains(&out, "moved to sequence numbers"));
    assert!(vault.join("audit.log.v1").exists());
}

/// A migration whose old log failed its chain check never stops the vault
/// opening, but every open while the old log is kept warns, and `audit
/// verify` fails, saying the entries before the migration cannot be trusted.
#[test]
fn test_audit_verify_fails_after_a_failed_migration() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    write_format1_audit_log(&vault, true);

    let out = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&out);
    assert!(output_contains(&out, "FAILED its chain check"));
    let out = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&out);
    assert!(output_contains(&out, "FAILED its chain check"));

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_failure(&out);
    assert!(output_contains(&out, "cannot be trusted"));
    assert!(output_contains(&out, "audit.log.v1"));

    // Once retention has removed every entry from before the migration, the
    // chain itself checks out and only notes the failed migration, but verify
    // still fails while the warning waits for the owner's acknowledgement.
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["audit", "retention", "--max-entries", "2", "--apply"])
            .run(),
    );
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_failure(&out);
    assert!(output_contains(&out, "hash chain is valid"));
    assert!(output_contains(&out, "None of them remain"));

    // Deleting the kept old log does not silence the warning; it says the
    // kept log is missing until the owner acknowledges it.
    std::fs::remove_file(vault.join("audit.log.v1")).unwrap();
    let out = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&out);
    assert!(output_contains(&out, "FAILED its chain check"));
    assert!(output_contains(&out, "audit.log.v1 is missing"));
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_failure(&out);
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "acknowledge"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "Acknowledged"));
    let out = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&out);
    assert!(!output_contains(&out, "FAILED its chain check"));
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["audit", "verify"])
            .run(),
    );
}

/// The latest session cut off the audit log is reported on every unlock,
/// `audit verify` exits 1 until the owner acknowledges it, and the
/// acknowledgement is itself recorded.
#[test]
fn test_audit_verify_fails_on_a_rollback_until_acknowledged() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k1"])
            .run(),
    );
    let before = std::fs::read(vault.join("audit.log")).unwrap();
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k2"])
            .run(),
    );
    std::fs::write(vault.join("audit.log"), before).unwrap();

    for _ in 0..2 {
        let out = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
        assert_success(&out);
        assert!(output_contains(&out, "replaced or cut back"));
    }
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_failure(&out);
    assert!(output_contains(&out, "replaced or cut back"));

    // Without KEEP_YES and without a terminal to confirm on, nothing is
    // acknowledged; with it, what is acknowledged is shown first.
    let mut unconfirmed = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "acknowledge"]);
    unconfirmed.cmd.env_remove("KEEP_YES");
    let out = unconfirmed.run();
    assert_failure(&out);
    assert!(output_contains(&out, "About to acknowledge"));
    assert!(output_contains(&out, "replaced or cut back"));
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_failure(&out);
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "acknowledge"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "About to acknowledge"));
    assert!(output_contains(&out, "Acknowledged"));
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "acknowledge"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "Nothing to acknowledge"));
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "verify"])
        .run();
    assert_success(&out);
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "stats"])
        .run();
    assert_success(&out);
}

/// `audit stats` reports the count of each event type; two `generate`s show as
/// two key generations.
#[test]
fn test_audit_stats_counts_key_generation() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    for name in ["k1", "k2"] {
        assert_success(
            &KeepCmd::new(&bin)
                .path(&vault)
                .args(["generate", "--name", name])
                .run(),
        );
    }

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "stats"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "Generated: 2"));
}

/// `audit retention --apply` is refused without a policy bound (it must never
/// guess), and a bound without `--apply` reports a dry run rather than deleting.
#[test]
fn test_audit_retention_apply_requires_policy_bound() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("audit-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    // --apply with no bound: refused.
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "retention", "--apply"])
        .run();
    assert_failure(&out);

    // A bound without --apply: dry run, nothing deleted.
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["audit", "retention", "--max-entries", "5"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "NOT applied"));
}

// -----------------------------------------------------------------------------
// #434 Area 5: bitcoin address / descriptor (BIP-86 Taproot derivation)
// -----------------------------------------------------------------------------

/// Extract the address printed on the `Index <index>:` line of `bitcoin address`
/// output (`out.info` writes to stderr; check both streams).
fn extract_address_at(output: &Output, index: u32) -> String {
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let needle = format!("Index {index}: ");
    for line in combined.lines() {
        if let Some(pos) = line.find(&needle) {
            return line[pos + needle.len()..].trim().to_string();
        }
    }
    panic!("no 'Index {index}:' line in output:\n{combined}");
}

/// `bitcoin address` derives a BIP-86 Taproot address whose HRP matches the
/// requested network (mainnet -> bc1p, testnet -> tb1p).
#[test]
fn test_bitcoin_address_taproot_per_network() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("btc-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    let testnet = KeepCmd::new(&bin)
        .path(&vault)
        .args(["bitcoin", "address", "--key", "k", "--network", "testnet"])
        .run();
    assert_success(&testnet);
    assert!(output_contains(&testnet, "tb1p"), "testnet taproot HRP");

    let mainnet = KeepCmd::new(&bin)
        .path(&vault)
        .args(["bitcoin", "address", "--key", "k", "--network", "mainnet"])
        .run();
    assert_success(&mainnet);
    assert!(output_contains(&mainnet, "bc1p"), "mainnet taproot HRP");
}

/// `keep bitcoin sign` spends the addresses `keep bitcoin address` hands out: the
/// signature verifies under each address's BIP-86 output key with the BIP-341 sighash
/// (what a node checks), change back to the wallet is shown as change, and a PSBT
/// with no input of this key is refused rather than "signed" for zero inputs.
#[test]
fn test_bitcoin_sign_spends_the_wallets_own_addresses() {
    use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
    use bitcoin::hashes::Hash;
    use bitcoin::psbt::Psbt;
    use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache};
    use bitcoin::{
        absolute::LockTime, transaction::Version, Address, Amount, Network, OutPoint, ScriptBuf,
        Sequence, Transaction, TxIn, TxOut, Witness,
    };
    use std::str::FromStr;

    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("btc-sign-vault");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );
    let desc = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "bitcoin",
            "descriptor",
            "--key",
            "k",
            "--network",
            "regtest",
        ])
        .run();
    assert_success(&desc);
    let text = String::from_utf8_lossy(&desc.stdout).to_string();
    let external = text
        .split_whitespace()
        .find(|w| w.starts_with("tr([") && w.contains("/0/*"))
        .expect("external descriptor");
    let fp = Fingerprint::from_str(&external[4..12]).unwrap();
    let xpub_str = external
        .split(']')
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let account = Xpub::from_str(xpub_str).unwrap();

    let secp = Secp256k1::new();
    let child = |chain: u32, index: u32| {
        let path = DerivationPath::from_str(&format!("m/{chain}/{index}")).unwrap();
        let xonly = account
            .derive_pub(&secp, &path)
            .unwrap()
            .public_key
            .x_only_public_key()
            .0;
        let full = DerivationPath::from_str(&format!("m/86'/1'/0'/{chain}/{index}")).unwrap();
        let spk = Address::p2tr(&secp, xonly, None, Network::Regtest).script_pubkey();
        (xonly, full, spk)
    };

    let addresses = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "bitcoin",
            "address",
            "--key",
            "k",
            "--count",
            "1",
            "--network",
            "regtest",
        ])
        .run();
    assert_success(&addresses);
    let (key0, path0, spk0) = child(0, 0);
    let addr0 = Address::from_script(&spk0, Network::Regtest)
        .unwrap()
        .to_string();
    assert!(
        output_contains(&addresses, &addr0),
        "the descriptor's /0/0 must be the first address keep hands out"
    );
    let (key_c, path_c, spk_c) = child(1, 0);

    let build = |spend: ScriptBuf, origin: Option<(XOnlyPublicKey, DerivationPath)>| {
        let tx = Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(30_000),
                    script_pubkey: ScriptBuf::new_op_return([0u8; 4]),
                },
                TxOut {
                    value: Amount::from_sat(69_000),
                    script_pubkey: spk_c.clone(),
                },
            ],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: spend,
        });
        if let Some((key, path)) = origin {
            psbt.inputs[0].tap_internal_key = Some(key);
            psbt.inputs[0]
                .tap_key_origins
                .insert(key, (vec![], (fp, path)));
        }
        psbt.outputs[1]
            .tap_key_origins
            .insert(key_c, (vec![], (fp, path_c.clone())));
        psbt
    };

    let sign = |psbt: &Psbt, name: &str, yes: bool| {
        let file = dir.path().join(name);
        let b64 = bitcoin::base64::Engine::encode(
            &bitcoin::base64::engine::general_purpose::STANDARD,
            psbt.serialize(),
        );
        std::fs::write(&file, b64).unwrap();
        let signed = dir.path().join(format!("{name}.signed"));
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "bitcoin",
                "sign",
                "--key",
                "k",
                "--psbt",
                file.to_str().unwrap(),
                "-o",
                signed.to_str().unwrap(),
                "--network",
                "regtest",
            ])
            .args(yes.then_some("--yes"))
            .run();
        (out, signed)
    };

    let psbt = build(spk0.clone(), Some((key0, path0)));
    // KEEP_YES is set by KeepCmd and stdin is not a terminal: without --yes the
    // prompt cannot be skipped, so nothing is signed.
    let (out, signed) = sign(&psbt, "unconfirmed.psbt", false);
    assert_failure(&out);
    assert!(output_contains(&out, "pass --yes"), "{out:?}");
    assert!(!signed.exists());

    let (out, signed) = sign(&psbt, "own.psbt", true);
    assert_success(&out);
    assert!(output_contains(&out, "Signed 1 input"));
    assert!(
        output_contains(&out, "(change)"),
        "change to /1/0 must be shown as change"
    );
    assert!(output_contains(&out, "Fee"));
    assert!(output_contains(&out, "this key's, will be signed"));
    assert!(output_contains(&out, "Leaving this wallet"));
    assert!(
        output_contains(&out, "31000 sats"),
        "100000 in, 69000 change back"
    );
    let data = std::fs::read_to_string(&signed).unwrap();
    let bytes = bitcoin::base64::Engine::decode(
        &bitcoin::base64::engine::general_purpose::STANDARD,
        data.trim(),
    )
    .unwrap();
    let signed = Psbt::deserialize(&bytes).unwrap();
    let sig = signed.inputs[0].tap_key_sig.expect("tap_key_sig");
    let prevouts = [signed.inputs[0].witness_utxo.clone().unwrap()];
    let sighash = SighashCache::new(&signed.unsigned_tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), sig.sighash_type)
        .unwrap();
    let output_key = XOnlyPublicKey::from_slice(&spk0.as_bytes()[2..34]).unwrap();
    assert!(
        secp.verify_schnorr(
            &sig.signature,
            &Message::from_digest(sighash.to_byte_array()),
            &output_key
        )
        .is_ok(),
        "the signature must verify under the address's output key"
    );

    let mut other = [0u8; 32];
    other[31] = 9;
    let (stranger, _) = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &other)
        .unwrap()
        .x_only_public_key();
    let foreign = Address::p2tr(&secp, stranger, None, Network::Regtest).script_pubkey();
    let (out, _) = sign(&build(foreign, None), "foreign.psbt", true);
    assert_failure(&out);
    assert!(output_contains(
        &out,
        "no input in this PSBT spends one of this key's addresses"
    ));
}

/// BIP-86 derivation is deterministic (same key+index -> same address) and each
/// index yields a distinct address.
#[test]
fn test_bitcoin_address_is_deterministic_per_index() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("btc-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    let addr_cmd = |bin: &Path, vault: &Path| {
        KeepCmd::new(bin)
            .path(vault)
            .args([
                "bitcoin",
                "address",
                "--key",
                "k",
                "--count",
                "3",
                "--network",
                "testnet",
            ])
            .run()
    };

    let first = addr_cmd(&bin, &vault);
    let second = addr_cmd(&bin, &vault);
    // Same index reproduces the same address across runs.
    assert_eq!(
        extract_address_at(&first, 0),
        extract_address_at(&second, 0),
        "BIP-86 derivation must be deterministic"
    );
    // Distinct indexes yield distinct addresses.
    let a0 = extract_address_at(&first, 0);
    let a1 = extract_address_at(&first, 1);
    let a2 = extract_address_at(&first, 2);
    assert_ne!(a0, a1);
    assert_ne!(a1, a2);
    assert_ne!(a0, a2);
    assert!(a0.starts_with("tb1p"));
}

/// `bitcoin descriptor` exports a BIP-86 `tr(...)` output descriptor.
#[test]
fn test_bitcoin_descriptor_is_taproot() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("btc-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "bitcoin",
            "descriptor",
            "--key",
            "k",
            "--network",
            "testnet",
        ])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "tr("), "BIP-86 taproot descriptor");
}

/// An unrecognized `--network` is rejected.
#[test]
fn test_bitcoin_rejects_invalid_network() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("btc-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "k"])
            .run(),
    );

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "bitcoin",
            "address",
            "--key",
            "k",
            "--network",
            "notanetwork",
        ])
        .run();
    assert_failure(&out);
}

// -----------------------------------------------------------------------------
// #434 Area 8: config (show/path/init) and migrate status
// -----------------------------------------------------------------------------

/// `config init` creates the config file, `path` prints its location, and `show`
/// renders the summary. The config home is isolated via HOME + XDG_CONFIG_HOME so
/// the test never touches the real user config; a second `init` refusing to
/// overwrite proves the file was created (path-agnostic across platforms).
#[test]
fn test_config_init_path_and_show_isolated() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let cfg_home = dir.path().join("config");
    let home = dir.path().join("home");

    let cmd = |args: &[&str]| {
        KeepCmd::new(&bin)
            .env("XDG_CONFIG_HOME", cfg_home.to_str().unwrap())
            .env("HOME", home.to_str().unwrap())
            .args(args)
            .run()
    };

    // path prints a config.toml location.
    let out = cmd(&["config", "path"]);
    assert_success(&out);
    assert!(output_contains(&out, "config.toml"));

    // init creates it; a second init detects it already exists (so it now does).
    assert_success(&cmd(&["config", "init"]));
    let again = cmd(&["config", "init"]);
    assert_success(&again);
    assert!(output_contains(&again, "already exists"));

    // show renders the config summary.
    let out = cmd(&["config", "show"]);
    assert_success(&out);
    assert!(output_contains(&out, "Config file"));
}

/// `migrate status` on a freshly created vault reports the current schema and no
/// pending migration.
#[test]
fn test_migrate_status_fresh_vault_needs_no_migration() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("mig-vault");

    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["migrate", "status"])
        .run();
    assert_success(&out);
    assert!(output_contains(&out, "Needs migration"));
    assert!(output_contains(&out, "false"));
}

// -----------------------------------------------------------------------------
// #434 Area 1: NIP-46 bunker end-to-end (keep's core promise)
//
// Launch a headless `keep serve` bunker as a subprocess against an in-process
// mock relay, connect a real nostr client, request a signature over NIP-46, and
// verify the returned event's BIP-340 signature. This drives the whole CLI serve
// path end to end, not just the library.
// -----------------------------------------------------------------------------

/// A running `keep serve` child, killed on drop (headless serve never exits on
/// its own).
struct ServeChild {
    child: std::process::Child,
}

impl Drop for ServeChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawn `keep serve --headless` against `relay`, scrape the `bunker://` URL it
/// prints to stderr, and return the running child (killed on drop) plus the URL.
/// A reader thread drains stderr so the pipe never stalls the child.
fn spawn_bunker(bin: &Path, vault: &Path, relay: &str) -> (ServeChild, String) {
    use std::io::{BufRead, BufReader};
    let mut child = Command::new(bin)
        .env("KEEP_PASSWORD", TEST_PASSWORD)
        .env("KEEP_YES", "1")
        .env("KEEP_ALLOW_WS", "1") // accept the loopback ws:// mock relay
        .arg("--path")
        .arg(vault)
        .args(["serve", "--headless", "--relay", relay])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keep serve");

    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        let mut sent = false;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break, // child exited / stderr closed
                Ok(_) => {
                    if !sent {
                        if let Some(pos) = line.find("bunker://") {
                            let _ = tx.send(line[pos..].trim().to_string());
                            sent = true;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });
    let url = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("keep serve must print a bunker:// URL within 15s");
    (ServeChild { child }, url)
}

/// NIP-44-encrypt a `{id,method,params}` request and send it to the bunker as a
/// `Kind::NostrConnect` event.
async fn send_nip46(
    client: &nostr_sdk::Client,
    client_keys: &nostr_sdk::Keys,
    server_pubkey: &nostr_sdk::PublicKey,
    request: &serde_json::Value,
) {
    use nostr_sdk::prelude::*;
    let json = request.to_string();
    let encrypted = nip44::encrypt(
        client_keys.secret_key(),
        server_pubkey,
        &json,
        nip44::Version::V2,
    )
    .expect("nip44 encrypt");
    let event = EventBuilder::new(Kind::NostrConnect, &encrypted)
        .tag(Tag::public_key(*server_pubkey))
        .sign_with_keys(client_keys)
        .expect("sign nip46 request");
    client.send_event(&event).await.expect("send_event");
}

/// Wait up to `timeout` for a decrypted NIP-46 response from the bunker whose
/// JSON `id` matches `expected_id`. `notifications` must be created BEFORE the
/// request is sent so a fast response cannot be dropped.
async fn await_nip46(
    notifications: &mut tokio::sync::broadcast::Receiver<nostr_sdk::RelayPoolNotification>,
    client_keys: &nostr_sdk::Keys,
    server_pubkey: &nostr_sdk::PublicKey,
    expected_id: &str,
    timeout: Duration,
) -> Option<serde_json::Value> {
    use nostr_sdk::prelude::*;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.checked_duration_since(tokio::time::Instant::now())?;
        let event = match tokio::time::timeout(remaining, notifications.recv()).await {
            Ok(Ok(RelayPoolNotification::Event { event, .. })) => event,
            _ => continue,
        };
        if event.kind != Kind::NostrConnect || event.pubkey != *server_pubkey {
            continue;
        }
        let decrypted = match nip44::decrypt(
            client_keys.secret_key(),
            server_pubkey,
            event.content.as_str(),
        ) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let json: serde_json::Value = match serde_json::from_str(&decrypted) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if json.get("id").and_then(|v| v.as_str()) != Some(expected_id) {
            continue;
        }
        return Some(json);
    }
}

#[tokio::test]
async fn test_serve_bunker_e2e_sign_verifies() {
    use nostr_sdk::prelude::*;

    let bin = match keep_binary() {
        Some(b) => b,
        None => {
            eprintln!("SKIPPED: keep binary not found (build with: cargo build -p keep-cli)");
            return;
        }
    };

    // Required once before any nostr/TLS client work.
    keep_frost_net::install_default_crypto_provider();

    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("bunker-vault");

    // A single-key vault: `keep serve` runs in single-key mode and signs with it.
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "signer"])
            .run(),
    );

    let mock = common::start_mock_relay().await;
    let relay_url = mock.url().await.to_string();

    // Launch the headless bunker against the mock relay and read its bunker:// URL.
    let (_serve, bunker_url) = spawn_bunker(&bin, &vault, &relay_url);
    let parsed = url::Url::parse(&bunker_url).expect("bunker url parses");
    let server_pubkey =
        PublicKey::from_hex(parsed.host_str().expect("bunker host")).expect("server pubkey");
    let secret = parsed
        .query_pairs()
        .find(|(k, _)| k == "secret")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();

    // The URL is printed before the bunker finishes subscribing on the relay.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let client_keys = Keys::generate();
    let client = Client::new(client_keys.clone());
    client.add_relay(&relay_url).await.unwrap();
    client.connect().await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    client
        .subscribe(
            Filter::new()
                .kind(Kind::NostrConnect)
                .author(server_pubkey)
                .pubkey(client_keys.public_key()),
            None,
        )
        .await
        .expect("subscribe to bunker responses");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut notifications = client.notifications();

    // 1. connect -> ack
    let connect_req = serde_json::json!({
        "id": "req-connect",
        "method": "connect",
        "params": [server_pubkey.to_hex(), secret],
    });
    send_nip46(&client, &client_keys, &server_pubkey, &connect_req).await;
    let ack = await_nip46(
        &mut notifications,
        &client_keys,
        &server_pubkey,
        "req-connect",
        Duration::from_secs(10),
    )
    .await
    .expect("connect must respond");
    assert_eq!(
        ack.get("result").and_then(|v| v.as_str()),
        Some("ack"),
        "connect must ack, got {ack}"
    );

    // 2. get_public_key -> the key the bunker will sign with
    let gpk_req = serde_json::json!({"id": "req-gpk", "method": "get_public_key", "params": []});
    send_nip46(&client, &client_keys, &server_pubkey, &gpk_req).await;
    let gpk = await_nip46(
        &mut notifications,
        &client_keys,
        &server_pubkey,
        "req-gpk",
        Duration::from_secs(10),
    )
    .await
    .expect("get_public_key must respond");
    let signer_hex = gpk
        .get("result")
        .and_then(|v| v.as_str())
        .expect("get_public_key result")
        .to_string();

    // 3. sign_event -> a signed kind-1 note that MUST verify
    let request_content = "keep serve bunker e2e signing payload";
    let unsigned = serde_json::json!({
        "kind": 1,
        "content": request_content,
        "tags": [],
        "created_at": Timestamp::now().as_secs(),
    });
    let sign_req = serde_json::json!({
        "id": "req-sign",
        "method": "sign_event",
        "params": [serde_json::to_string(&unsigned).unwrap()],
    });
    send_nip46(&client, &client_keys, &server_pubkey, &sign_req).await;
    let resp = await_nip46(
        &mut notifications,
        &client_keys,
        &server_pubkey,
        "req-sign",
        Duration::from_secs(10),
    )
    .await
    .expect("sign_event must respond");

    let result_str = resp
        .get("result")
        .and_then(|v| v.as_str())
        .expect("sign_event response must include result");
    let signed = Event::from_json(result_str).expect("result is a JSON-stringified signed event");

    // verify() recomputes the id and checks the BIP-340 signature + pubkey binding.
    signed.verify().expect("returned event MUST verify");
    assert_eq!(
        signed.content, request_content,
        "content must match request"
    );
    assert_eq!(signed.kind, Kind::TextNote, "kind must match request");
    assert_eq!(
        signed.pubkey.to_hex(),
        signer_hex,
        "event must be signed under the bunker's signer key"
    );

    client.disconnect().await;
    drop(mock); // keep the relay alive until the flow completes
}

// -----------------------------------------------------------------------------
// #533: read-only `keep list` coexists with a running daemon (inspect socket)
// -----------------------------------------------------------------------------

/// While `keep serve` holds redb's exclusive writer lock, `keep list` must still
/// work by routing through the daemon's inspect socket, not fail on the lock.
#[tokio::test]
async fn test_list_coexists_with_running_daemon() {
    let bin = match keep_binary() {
        Some(b) => b,
        None => {
            eprintln!("SKIPPED: keep binary not found (build with: cargo build -p keep-cli)");
            return;
        }
    };

    keep_frost_net::install_default_crypto_provider();

    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("daemon-vault");

    // Create a key BEFORE the daemon starts, so `list` has something to show.
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args(["generate", "--name", "daemonkey"])
            .run(),
    );

    // Sanity: `list` works normally when no daemon holds the vault.
    let before = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&before);
    assert!(output_contains(&before, "daemonkey"));

    // Start the daemon (holds the writer lock + serves the inspect socket).
    let mock = common::start_mock_relay().await;
    let relay = mock.url().await.to_string();
    let (_serve, _bunker_url) = spawn_bunker(&bin, &vault, &relay);
    // Let the inspect socket bind after the bunker URL is printed.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // `list` now must route through the daemon (the direct open would fail on the
    // exclusive lock).
    let during = KeepCmd::new(&bin).path(&vault).args(["list"]).run();
    assert_success(&during);
    assert!(
        output_contains(&during, "daemonkey"),
        "list must show the key via the daemon:\n{}",
        String::from_utf8_lossy(&during.stderr)
    );
    assert!(
        output_contains(&during, "via running daemon"),
        "list must indicate it came from the daemon"
    );

    drop(mock);
}

/// The documented CLI ceremony creates a group: each participant enrolls a
/// subkey, the coordinator publishes the roster, and every participant runs
/// `dkg` with its own group name and the coordinator's group id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_software_dkg_ceremony_creates_one_group() {
    let Some(announcements) = run_software_dkg_ceremony(true, true).await else {
        return;
    };
    assert_eq!(announcements, 1, "--publish must announce the roster");
}

/// By default the roster never reaches the relay: the coordinator prints the
/// `dkg` command with the subkeys in it, and the participants run that command
/// as printed, so nothing on the relay says who holds the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_software_dkg_ceremony_runs_on_an_unpublished_roster() {
    let Some(announcements) = run_software_dkg_ceremony(false, false).await else {
        return;
    };
    assert_eq!(announcements, 0, "the roster reached the relay unasked");
}

/// `group-create` prints a command participants paste into a shell, so a
/// group name or relay that a shell would read as more than one word or as a
/// second command is refused before anything is printed.
#[test]
fn test_group_create_refuses_a_name_or_relay_unsafe_to_print() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("coordinator");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let subkeys: Vec<String> = (1..=2u8)
        .map(|seed| {
            let sk = nostr_sdk::SecretKey::from_slice(&[seed; 32]).unwrap();
            nostr_sdk::Keys::new(sk).public_key().to_hex()
        })
        .collect();
    let create = |name: &str, relay: &str| {
        let name_arg = format!("--name={name}");
        KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "frost",
                "network",
                "group-create",
                &name_arg,
                "--threshold",
                "2",
                "--participants",
                "2",
                "--relay",
                relay,
                "--participant-subkey",
                &subkeys[0],
                "--participant-subkey",
                &subkeys[1],
            ])
            .run()
    };

    assert_success(&create("team one", "wss://relay.example"));
    for name in ["team; rm -rf ~", "$(id)", "it's", "-x", "", &"x".repeat(65)] {
        let out = create(name, "wss://relay.example");
        assert!(!out.status.success(), "name {name:?} was accepted");
        assert!(output_contains(&out, "group name must be"), "name {name:?}");
    }
    let out = create("team", "not a relay");
    assert!(!out.status.success(), "a non-URL relay was accepted");
    assert!(output_contains(&out, "is not a relay URL"));
}

const COORDINATOR_NAME: &str = "shared roster";

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Runs a 2-of-3 ceremony over a mock relay, the roster published or handed
/// over in the command `group-create` prints. Asserts all three participants
/// derive one group key and one wallet, on the group's own chaincode unless
/// `legacy_chaincode`, and returns how many group announcements the relay
/// holds afterwards, or `None` when the binary is not built.
async fn run_software_dkg_ceremony(publish: bool, legacy_chaincode: bool) -> Option<usize> {
    use nostr_sdk::{Client, Filter, Keys, Kind};

    let Some(bin) = keep_binary() else {
        eprintln!("SKIPPED: keep binary not found (build with: cargo build -p keep-cli)");
        return None;
    };
    keep_frost_net::install_default_crypto_provider();

    let mock = common::start_mock_relay().await;
    let relay = mock.url().await.to_string();
    let dir = TempDir::new().unwrap();
    // The first participant enrolls under the coordinator's group name; the
    // others under names of their own, which `--name` maps to the group.
    let names = [COORDINATOR_NAME, "bob-group", "carol-group"];
    let vaults: Vec<PathBuf> = (1..=3).map(|i| dir.path().join(format!("v{i}"))).collect();

    let mut subkeys = Vec::new();
    for (vault, name) in vaults.iter().zip(names) {
        assert_success(&KeepCmd::new(&bin).path(vault).args(["init"]).run());
        let out = KeepCmd::new(&bin)
            .path(vault)
            .args(["frost", "network", "group-subkey", "--group", name])
            .run();
        assert_success(&out);
        let text = String::from_utf8_lossy(&out.stderr).to_string()
            + &String::from_utf8_lossy(&out.stdout);
        let hex = text
            .lines()
            .find(|l| l.contains("Subkey pubkey (hex)"))
            .and_then(|l| l.split_whitespace().last())
            .expect("subkey hex printed")
            .to_string();
        subkeys.push(hex);
    }

    let mut create = vec![
        "frost",
        "network",
        "group-create",
        "--name",
        COORDINATOR_NAME,
        "--threshold",
        "2",
        "--participants",
        "3",
        "--relay",
        &relay,
    ];
    if publish {
        create.push("--publish");
    }
    for subkey in &subkeys {
        create.push("--participant-subkey");
        create.push(subkey);
    }
    let created = KeepCmd::new(&bin).path(&vaults[0]).args(&create).run();
    assert_success(&created);
    let text = String::from_utf8_lossy(&created.stderr).to_string()
        + &String::from_utf8_lossy(&created.stdout);
    let group_id = text
        .lines()
        .find(|l| l.contains("Group ID"))
        .and_then(|l| l.split_whitespace().last())
        .expect("group id printed")
        .to_string();
    // The unpublished roster travels in the printed command, which the
    // participants run through a shell exactly as printed.
    let printed = text
        .lines()
        .filter(|l| l.contains("--participant-subkey"))
        .find_map(|l| {
            l.split_once("keep frost network dkg ")
                .map(|(_, rest)| rest)
        })
        .map(str::to_string);
    assert_eq!(printed.is_some(), !publish, "unexpected output:\n{text}");

    let runs: Vec<_> = vaults
        .iter()
        .zip(names)
        .enumerate()
        .map(|(i, (vault, name))| {
            let index = (i + 1).to_string();
            let mut cmd = match &printed {
                Some(args) => {
                    let args = args
                        .replace("'GROUP_SUBKEY_NAME'", &shell_quote(name))
                        .replace("INDEX", &index);
                    // The coordinator's name is the default, so a participant
                    // who enrolled under it can leave --name out.
                    let args = if name == COORDINATOR_NAME {
                        let without =
                            args.replace(&format!(" --name {}", shell_quote(COORDINATOR_NAME)), "");
                        assert!(!without.contains("--name"), "--name not dropped: {without}");
                        without
                    } else {
                        args
                    };
                    let mut cmd = Command::new("sh");
                    cmd.arg("-c").arg(format!(
                        "exec \"$0\" --path \"$1\" frost network dkg {args}"
                    ));
                    cmd.arg(&bin).arg(vault);
                    cmd
                }
                None => {
                    let mut cmd = Command::new(&bin);
                    cmd.arg("--path").arg(vault).args([
                        "frost",
                        "network",
                        "dkg",
                        "--group",
                        name,
                        "--group-id",
                        &group_id,
                        "--threshold",
                        "2",
                        "--participants",
                        "3",
                        "--index",
                        &index,
                        "--relay",
                        &relay,
                    ]);
                    cmd
                }
            };
            if legacy_chaincode {
                cmd.arg("--legacy-chaincode");
            }
            cmd.env("KEEP_PASSWORD", TEST_PASSWORD)
                .env("KEEP_YES", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            cmd.spawn().expect("spawn dkg")
        })
        .collect();
    let outputs: Vec<Output> = tokio::task::spawn_blocking(move || {
        runs.into_iter()
            .map(|c| c.wait_with_output().expect("dkg output"))
            .collect()
    })
    .await
    .unwrap();

    let mut group_keys = Vec::new();
    for out in &outputs {
        assert_success(out);
        let text = String::from_utf8_lossy(&out.stderr).to_string()
            + &String::from_utf8_lossy(&out.stdout);
        let key = text
            .lines()
            .find(|l| l.contains("Group public key"))
            .and_then(|l| l.split_whitespace().last())
            .expect("group key printed")
            .to_string();
        group_keys.push(key);
    }
    assert_eq!(group_keys[0], group_keys[1]);
    assert_eq!(group_keys[1], group_keys[2]);

    let group: [u8; 32] = hex::decode(&group_keys[0]).unwrap().try_into().unwrap();
    let npub = keep_core::keys::bytes_to_npub(&group);
    let wallets: Vec<(String, [u8; 32])> = vaults
        .iter()
        .map(|vault| {
            assert_success(
                &KeepCmd::new(&bin)
                    .path(vault)
                    .args(["wallet", "descriptor", "--group", &npub])
                    .args(["--network", "regtest"])
                    .run(),
            );
            let mut keep = keep_core::Keep::open(vault).unwrap();
            keep.unlock(TEST_PASSWORD).unwrap();
            let descriptor = keep.get_wallet_descriptor(&group).unwrap().unwrap();
            let chaincode = keep_core::frost_bip32::bip86_wallet_chaincode(
                &group,
                &descriptor.external_descriptor,
                "regtest",
            )
            .unwrap();
            (descriptor.external_descriptor.clone(), chaincode)
        })
        .collect();
    assert_eq!(wallets[0], wallets[1]);
    assert_eq!(wallets[1], wallets[2]);
    assert_eq!(
        wallets[0].1 == keep_core::frost_bip32::legacy_chaincode(&group),
        legacy_chaincode
    );

    let client = Client::new(Keys::generate());
    client.add_relay(&relay).await.unwrap();
    client.connect().await;
    let announcements = client
        .fetch_events(
            Filter::new().kind(Kind::Custom(31101)),
            Duration::from_secs(5),
        )
        .await
        .expect("query the relay")
        .len();
    client.disconnect().await;
    Some(announcements)
}

/// A piped secret value larger than a record can hold is refused, and nothing
/// is stored; one that fits is stored and listed.
#[test]
fn test_secret_add_refuses_a_value_too_large_to_store() {
    use std::io::Write;
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("secrets");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let add = |name: &str, value: &[u8]| {
        let mut child = Command::new(&bin)
            .env("KEEP_PASSWORD", TEST_PASSWORD)
            .env("KEEP_YES", "1")
            .arg("--path")
            .arg(&vault)
            .args(["secret", "add", "--name", name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn secret add");
        // A refusal may close stdin before every byte is written.
        let _ = child.stdin.take().unwrap().write_all(value);
        child.wait_with_output().expect("secret add output")
    };
    let too_large = add("huge", &vec![b'a'; 2 * 1024 * 1024]);
    assert_failure(&too_large);
    assert!(
        output_contains(&too_large, "secret value too large"),
        "{too_large:?}"
    );
    let fits = add("small", b"token");
    assert_success(&fits);
    let listed = KeepCmd::new(&bin)
        .path(&vault)
        .args(["secret", "list"])
        .run();
    assert_success(&listed);
    assert!(output_contains(&listed, "small") && !output_contains(&listed, "huge"));
}

/// `keep wallet sign --local` signs exactly the inputs that spend the group's
/// own addresses, each verifying under its output key, shows the change, and
/// asks first: KEEP_YES does not skip the prompt. Off mainnet it signs only
/// with `--any-network`, since the group's outputs are the same on mainnet.
#[test]
fn test_wallet_sign_message_proves_a_group_address_and_wallet_sign_refuses_one() {
    use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
    use bitcoin::hashes::Hash;
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};

    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-message");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                &npub,
                "--network",
                "regtest",
            ])
            .run(),
    );
    let descriptor = {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        keep.get_wallet_descriptor(&group)
            .unwrap()
            .unwrap()
            .external_descriptor
    };
    let address =
        keep_bitcoin::descriptor_address_at_index(&descriptor, bitcoin::Network::Regtest, 5)
            .unwrap();
    let message = "pay my rewards to lno1example";
    let sign_message = |address: &str, flags: &[&str]| {
        KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "sign-message",
                "--group",
                &npub,
                "--address",
                address,
            ])
            .args(["--message", message])
            .args(flags)
            .run()
    };

    // KEEP_YES is set and there is no terminal: only --yes signs.
    let out = sign_message(&address.to_string(), &[]);
    assert_failure(&out);
    assert!(output_contains(&out, "pass --yes"), "{out:?}");

    let out = sign_message(&address.to_string(), &["--yes"]);
    assert_success(&out);
    assert!(
        output_contains(&out, "proves the same mainnet address"),
        "{out:?}"
    );
    let signature = String::from_utf8_lossy(&out.stdout)
        .lines()
        .last()
        .unwrap()
        .trim()
        .to_string();
    let witness: bitcoin::Witness =
        bitcoin::consensus::deserialize(&STANDARD.decode(&signature).unwrap()).unwrap();
    let script_pubkey = address.script_pubkey();
    let to_sign = keep_bitcoin::bip322::to_sign(&script_pubkey, message.as_bytes()).unwrap();
    let sighash = SighashCache::new(&to_sign.unsigned_tx)
        .taproot_key_spend_signature_hash(
            0,
            &Prevouts::All(&[to_sign.inputs[0].witness_utxo.clone().unwrap()]),
            TapSighashType::Default,
        )
        .unwrap();
    bitcoin::secp256k1::Secp256k1::verification_only()
        .verify_schnorr(
            &bitcoin::secp256k1::schnorr::Signature::from_slice(&witness[0]).unwrap(),
            &bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array()),
            &bitcoin::XOnlyPublicKey::from_slice(&script_pubkey.as_bytes()[2..]).unwrap(),
        )
        .unwrap();

    let past =
        keep_bitcoin::descriptor_address_at_index(&descriptor, bitcoin::Network::Regtest, 1000)
            .unwrap();
    let out = sign_message(&past.to_string(), &["--yes"]);
    assert_failure(&out);
    assert!(output_contains(&out, "not among the first 1000"), "{out:?}");

    // The same proof handed to wallet sign is refused, though it shows as a
    // zero-value spend of the group's own output.
    let file = dir.path().join("message.psbt");
    write_psbt(&file, &to_sign);
    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "wallet",
            "sign",
            "--group",
            &npub,
            "--psbt",
            file.to_str().unwrap(),
        ])
        .args(["--local", "--any-network", "--yes"])
        .run();
    assert_failure(&out);
    assert!(output_contains(&out, "BIP-322 message proof"), "{out:?}");
}

/// A new group gets its own random wallet chaincode, `--legacy-chaincode`
/// stores none, the flag is refused with `--ed25519`, and only a group with
/// its own chaincode is warned about on a hardware import.
#[test]
fn test_frost_generate_legacy_chaincode() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-chaincodes");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generate = |name: &str, extra: &[&str]| {
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args(["frost", "generate", "--name", name])
            .args(extra)
            .run();
        assert_success(&out);
        npub_in(&out)
    };
    let random = generate("random", &[]);
    let legacy = generate("legacy", &["--legacy-chaincode"]);
    let chaincode = |npub: &str| {
        let group = keep_core::keys::npub_to_bytes(npub).unwrap();
        (
            group_chaincode(&vault, TEST_PASSWORD, &group),
            keep_core::frost_bip32::legacy_chaincode(&group),
        )
    };
    let (random_chaincode, random_legacy) = chaincode(&random);
    assert_ne!(random_chaincode, random_legacy);
    let (legacy_chaincode, legacy_legacy) = chaincode(&legacy);
    assert_eq!(legacy_chaincode, legacy_legacy);

    let device = dir.path().join("no-such-device");
    let import_stderr = |npub: &str| {
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "frost",
                "hardware",
                "import",
                "--device",
                device.to_str().unwrap(),
                "--group",
                npub,
                "--share",
                "1",
            ])
            .run();
        assert_failure(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let random_import = import_stderr(&random);
    assert!(
        random_import.contains("has its own wallet chaincode")
            && random_import.contains("--legacy-chaincode"),
        "{random_import}"
    );
    let legacy_import = import_stderr(&legacy);
    assert!(legacy_import.contains("Hardware Import"), "{legacy_import}");
    assert!(
        !legacy_import.contains("has its own wallet chaincode")
            && !legacy_import.contains("--legacy-chaincode"),
        "{legacy_import}"
    );

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["frost", "generate", "--ed25519", "--legacy-chaincode"])
        .run();
    assert_failure(&out);
}

/// `wallet descriptor` derives a legacy group's wallet from its public key
/// alone only when `--legacy-chaincode` asks for it, names that flag when no
/// share is stored, and refuses it for a group with its own chaincode.
#[test]
fn test_wallet_descriptor_legacy_chaincode_without_a_share() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("with-shares");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generate = |extra: &[&str]| {
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args(["frost", "generate", "--name", "g"])
            .args(extra)
            .run();
        assert_success(&out);
        npub_in(&out)
    };
    let random = generate(&[]);
    let legacy = generate(&["--legacy-chaincode"]);
    let descriptor = |vault: &std::path::Path, npub: &str, extra: &[&str]| {
        KeepCmd::new(&bin)
            .path(vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                npub,
                "--network",
                "regtest",
            ])
            .args(extra)
            .run()
    };
    let stored_chaincode = |vault: &std::path::Path, npub: &str| {
        let group = keep_core::keys::npub_to_bytes(npub).unwrap();
        let mut keep = keep_core::Keep::open(vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let stored = keep.get_wallet_descriptor(&group).unwrap();
        keep.lock();
        stored.map(|d| {
            keep_bitcoin::frost_psbt::descriptor_chaincode(&group, &d.external_descriptor)
                .unwrap()
                .unwrap()
        })
    };

    let out = descriptor(&vault, &random, &["--legacy-chaincode"]);
    assert_failure(&out);
    assert!(output_contains(&out, "own"), "{out:?}");
    assert_eq!(stored_chaincode(&vault, &random), None);
    let out = descriptor(&vault, &legacy, &["--legacy-chaincode"]);
    assert_success(&out);

    let watch = dir.path().join("watch-only");
    assert_success(&KeepCmd::new(&bin).path(&watch).args(["init"]).run());
    let out = descriptor(&watch, &legacy, &[]);
    assert_failure(&out);
    assert!(output_contains(&out, "--legacy-chaincode"), "{out:?}");
    assert_eq!(stored_chaincode(&watch, &legacy), None);
    let out = descriptor(&watch, &legacy, &["--legacy-chaincode"]);
    assert_success(&out);
    let group = keep_core::keys::npub_to_bytes(&legacy).unwrap();
    assert_eq!(
        stored_chaincode(&watch, &legacy),
        Some(keep_core::frost_bip32::legacy_chaincode(&group))
    );

    let group = keep_core::keys::npub_to_bytes(&random).unwrap();
    let own = {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        keep.frost_wallet_chaincode(&group).unwrap().unwrap()
    };
    {
        let export = keep_bitcoin::DescriptorExport::from_frost_wallet(
            &group,
            &own,
            None,
            bitcoin::Network::Regtest,
        )
        .unwrap();
        let mut keep = keep_core::Keep::open(&watch).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        keep.store_wallet_descriptor(&keep_core::WalletDescriptor {
            group_pubkey: group,
            external_descriptor: export.descriptor.clone(),
            internal_descriptor: export.internal_descriptor().unwrap(),
            network: "regtest".into(),
            created_at: 0,
            device_registrations: Vec::new(),
            policy_hash: [0; 32],
            version: 1,
            previous_descriptor_hash: None,
            policy: None,
        })
        .unwrap();
    }
    let out = descriptor(&watch, &random, &["--legacy-chaincode"]);
    assert_failure(&out);
    assert!(
        output_contains(&out, "keep wallet delete --group"),
        "{out:?}"
    );
    assert_eq!(stored_chaincode(&watch, &random), Some(own));
}

/// A group generated with its own random wallet chaincode: the stored
/// descriptor is on that chaincode, its first address is the group's under it
/// and not under the legacy one, and `keep wallet sign` spends those addresses
/// with signatures that verify.
#[test]
fn test_wallet_sign_local_spends_the_groups_addresses() {
    use keep_core::frost::taproot::{internal_key, TaprootTweak};

    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-wallet");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                &npub,
                "--network",
                "regtest",
            ])
            .run(),
    );

    let chaincode = group_chaincode(&vault, TEST_PASSWORD, &group);
    let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
    assert_ne!(chaincode, legacy);
    let stored = {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let stored = keep.get_wallet_descriptor(&group).unwrap().unwrap();
        keep.lock();
        stored
    };
    assert_eq!(
        keep_bitcoin::frost_psbt::descriptor_chaincode(&group, &stored.external_descriptor)
            .unwrap(),
        Some(chaincode)
    );
    let first = keep_bitcoin::descriptor_address_at_index(
        &stored.external_descriptor,
        keep_bitcoin::Network::Regtest,
        0,
    )
    .unwrap()
    .script_pubkey();
    let on = |chaincode: &[u8; 32]| {
        TaprootTweak::default()
            .script_pubkey(&internal_key(&group, chaincode, &[0, 0]).unwrap())
            .unwrap()
    };
    assert_eq!(first, on(&chaincode));
    assert_ne!(first, on(&legacy));

    let sign = |name: &str, psbt: &bitcoin::Psbt, flags: &[&str]| {
        let file = dir.path().join(name);
        write_psbt(&file, psbt);
        let signed = dir.path().join(format!("{name}.signed"));
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "sign",
                "--group",
                &npub,
                "--psbt",
                file.to_str().unwrap(),
                "-o",
                signed.to_str().unwrap(),
                "--local",
            ])
            .args(flags)
            .run();
        (out, signed)
    };

    let psbt = frost_wallet_psbt(&group, &chaincode, 1, &[[0, 0], [0, 2], [1, 4]]);
    let (out, signed) = sign("test-network.psbt", &psbt, &["--yes"]);
    assert_failure(&out);
    assert!(output_contains(&out, "pass --any-network"), "{out:?}");
    assert!(!signed.exists());

    let (out, signed) = sign("unconfirmed.psbt", &psbt, &["--any-network"]);
    assert_failure(&out);
    assert!(output_contains(&out, "pass --yes"), "{out:?}");
    assert!(!signed.exists());

    let (out, signed) = sign("spend.psbt", &psbt, &["--any-network", "--yes"]);
    assert_success(&out);
    assert!(output_contains(&out, "Signed 3 input(s)"));
    assert!(output_contains(&out, "(change)"));
    assert!(output_contains(&out, "Leaving this wallet"));
    assert!(output_contains(&out, "same scripts on mainnet"));
    assert_eq!(signed_key_path_inputs(&read_psbt(&signed)), vec![0, 1, 2]);

    let (out, _) = sign(
        "foreign.psbt",
        &frost_wallet_psbt(&group, &chaincode, 1, &[]),
        &["--any-network", "--yes"],
    );
    assert_failure(&out);
    assert!(output_contains(
        &out,
        "no input in this PSBT spends one of this group's addresses"
    ));

    assert_success(
        &KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                &npub,
                "--network",
                "mainnet",
            ])
            .run(),
    );
    let (out, signed) = sign(
        "mainnet.psbt",
        &frost_wallet_psbt(&group, &chaincode, 0, &[[0, 2], [1, 4]]),
        &["--yes"],
    );
    assert_success(&out);
    assert!(!output_contains(&out, "same scripts on mainnet"));
    assert_eq!(signed_key_path_inputs(&read_psbt(&signed)), vec![0, 1]);
}

/// Re-running `keep wallet descriptor` for a group moving off the legacy
/// chain rewrites the version on its own chain, or adds one, and never
/// replaces the legacy version.
#[test]
fn test_wallet_descriptor_keeps_a_stored_legacy_version() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-regenerate");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
    let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
    let legacy_external = keep_bitcoin::DescriptorExport::from_frost_wallet(
        &group,
        &legacy,
        None,
        keep_bitcoin::Network::Regtest,
    )
    .unwrap();
    let legacy_v1 = keep_core::WalletDescriptor {
        group_pubkey: group,
        external_descriptor: legacy_external.descriptor.clone(),
        internal_descriptor: legacy_external.internal_descriptor().unwrap(),
        network: "regtest".into(),
        created_at: 0,
        device_registrations: Vec::new(),
        policy_hash: [0; 32],
        version: 1,
        previous_descriptor_hash: None,
        policy: None,
    };
    let stored = || {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let own = keep.frost_wallet_chaincode(&group).unwrap().unwrap();
        keep.list_wallet_descriptor_versions(&group)
            .unwrap()
            .into_iter()
            .map(|d| {
                let chain = keep_core::frost_bip32::bip86_wallet_chaincode(
                    &group,
                    &d.external_descriptor,
                    &d.network,
                );
                (d.version, chain == Some(own))
            })
            .collect::<Vec<_>>()
    };
    {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        keep.store_wallet_descriptor(&legacy_v1).unwrap();
    }
    let regenerate = || {
        KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                &npub,
                "--network",
                "regtest",
            ])
            .run()
    };
    assert_success(&regenerate());
    assert_eq!(stored(), vec![(1, false), (2, true)]);
    assert_success(&regenerate());
    assert_eq!(stored(), vec![(1, false), (2, true)]);
    let mut keep = keep_core::Keep::open(&vault).unwrap();
    keep.unlock(TEST_PASSWORD).unwrap();
    assert_eq!(
        keep.list_wallet_descriptor_versions(&group).unwrap()[0].external_descriptor,
        legacy_v1.external_descriptor
    );
}

/// `keep wallet descriptor` leaves a stored version of its own wallet as it
/// is, so the predecessor hash a later version holds still names it.
#[test]
fn test_wallet_descriptor_leaves_its_stored_version_unchanged() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-kept");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
    let hashes = {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let own = keep.frost_wallet_chaincode(&group).unwrap().unwrap();
        let version = |chaincode: &[u8; 32], version: u32| {
            let export = keep_bitcoin::DescriptorExport::from_frost_wallet(
                &group,
                chaincode,
                None,
                keep_bitcoin::Network::Regtest,
            )
            .unwrap();
            keep_core::WalletDescriptor {
                group_pubkey: group,
                external_descriptor: export.descriptor.clone(),
                internal_descriptor: export.internal_descriptor().unwrap(),
                network: "regtest".into(),
                created_at: 0,
                device_registrations: Vec::new(),
                policy_hash: [0; 32],
                version,
                previous_descriptor_hash: None,
                policy: None,
            }
        };
        let mut v1 = version(&own, 1);
        v1.policy_hash = [9; 32];
        let mut v2 = version(&keep_core::frost_bip32::legacy_chaincode(&group), 2);
        v2.previous_descriptor_hash = Some(v1.canonical_hash());
        keep.store_wallet_descriptor(&v1).unwrap();
        keep.store_wallet_descriptor(&v2).unwrap();
        (v1.canonical_hash(), v2.canonical_hash())
    };

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "wallet",
            "descriptor",
            "--group",
            &npub,
            "--network",
            "regtest",
        ])
        .run();
    assert_success(&out);
    let mut keep = keep_core::Keep::open(&vault).unwrap();
    keep.unlock(TEST_PASSWORD).unwrap();
    let versions = keep.list_wallet_descriptor_versions(&group).unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(
        (versions[0].canonical_hash(), versions[1].canonical_hash()),
        hashes
    );
    assert_eq!(versions[1].previous_descriptor_hash, Some(hashes.0));
    assert!(output_contains(&out, "left unchanged"), "{out:?}");
}

/// A stored version `keep wallet descriptor` keeps is the one it prints, and
/// one whose change half is on another chain is refused rather than kept.
#[test]
fn test_wallet_descriptor_prints_and_checks_the_version_it_keeps() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-kept-row");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
    let export = |chaincode: &[u8; 32]| {
        keep_bitcoin::DescriptorExport::from_frost_wallet(
            &group,
            chaincode,
            None,
            keep_bitcoin::Network::Regtest,
        )
        .unwrap()
    };
    let own = {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        keep.frost_wallet_chaincode(&group).unwrap().unwrap()
    };
    let derived = export(&own);
    let unchecked = |s: &str| s.split('#').next().unwrap().to_string();
    let mut stored = keep_core::WalletDescriptor {
        group_pubkey: group,
        external_descriptor: unchecked(&derived.descriptor),
        internal_descriptor: unchecked(&derived.internal_descriptor().unwrap()),
        network: "regtest".into(),
        created_at: 0,
        device_registrations: Vec::new(),
        policy_hash: [0; 32],
        version: 1,
        previous_descriptor_hash: None,
        policy: None,
    };
    let write = |descriptor: &keep_core::WalletDescriptor| {
        let mut storage = keep_core::storage::Storage::open(&vault).unwrap();
        storage.unlock(TEST_PASSWORD).unwrap();
        storage.store_descriptor(descriptor).unwrap();
    };
    write(&stored);
    let regenerate = || {
        KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                &npub,
                "--network",
                "regtest",
            ])
            .run()
    };

    let out = regenerate();
    assert_success(&out);
    assert!(output_contains(&out, "left unchanged"), "{out:?}");
    let printed =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(printed.contains(&stored.external_descriptor), "{printed}");
    assert!(!printed.contains(&derived.descriptor), "{printed}");

    let read = || {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        format!(
            "{:?}",
            keep.list_wallet_descriptor_versions(&group).unwrap()
        )
    };

    stored.internal_descriptor = String::new();
    write(&stored);
    let before = read();
    let out = regenerate();
    assert_success(&out);
    assert!(
        output_contains(&out, "none: this stored version has no change descriptor"),
        "{out:?}"
    );
    assert_eq!(read(), before);

    stored.external_descriptor = stored.external_descriptor.replace("/0/*", "/<0;1>/*");
    write(&stored);
    let before = read();
    let out = regenerate();
    assert_success(&out);
    assert!(
        output_contains(&out, "the change branch of the receive descriptor"),
        "{out:?}"
    );
    assert!(!output_contains(&out, "none:"), "{out:?}");
    assert_eq!(read(), before);

    stored.external_descriptor = unchecked(&derived.descriptor);
    stored.internal_descriptor = unchecked(&export(&[8; 32]).internal_descriptor().unwrap());
    write(&stored);
    let before = read();
    let out = regenerate();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        output_contains(
            &out,
            &format!(
                "version 1 of the wallet descriptor of group {} has its change descriptor on \
                 another wallet chain than its receive descriptor. Nothing was changed.",
                hex::encode(group)
            )
        ),
        "{out:?}"
    );
    assert!(!output_contains(&out, "keep wallet delete"), "{out:?}");
    assert_eq!(read(), before, "the stored rows are unchanged");
}

/// `keep wallet descriptor` keeps a stored policy wallet, which cannot be
/// derived again, and a version on another network, writing its wallet as a
/// new version, and rewrites only its own version on the same network.
#[test]
fn test_wallet_descriptor_keeps_a_policy_wallet_and_other_networks() {
    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-policy");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
    let policy = keep_core::WalletDescriptor {
        group_pubkey: group,
        external_descriptor: "wsh(policy/0/*)".into(),
        internal_descriptor: "wsh(policy/1/*)".into(),
        network: "regtest".into(),
        created_at: 0,
        device_registrations: Vec::new(),
        policy_hash: [9; 32],
        version: 1,
        previous_descriptor_hash: None,
        policy: None,
    };
    {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        keep.store_wallet_descriptor(&policy).unwrap();
    }
    let stored = || {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let mut versions: Vec<_> = keep
            .list_wallet_descriptor_versions(&group)
            .unwrap()
            .into_iter()
            .map(|d| (d.version, d.network, d.external_descriptor))
            .collect();
        versions.sort();
        versions
    };
    let regenerate = |network: &str| {
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "descriptor",
                "--group",
                &npub,
                "--network",
                network,
            ])
            .run();
        assert_success(&out);
    };

    regenerate("regtest");
    let after_regtest = stored();
    assert_eq!(after_regtest.len(), 2, "{after_regtest:?}");
    assert_eq!(after_regtest[0].2, policy.external_descriptor);
    assert_eq!(after_regtest[1].0, 2);

    regenerate("testnet");
    let after_testnet = stored();
    assert_eq!(after_testnet.len(), 3, "{after_testnet:?}");
    assert_eq!(after_testnet[..2], after_regtest[..]);
    assert_eq!(after_testnet[2].0, 3);
    assert_ne!(after_testnet[2].1, "regtest");

    regenerate("regtest");
    assert_eq!(stored(), after_testnet);
}

/// A group whose stored versions are on two chaincodes: `keep wallet sign`
/// signs an input of each chain at the same path under its own chaincode, takes
/// change only on the latest version's chain, and `keep signer getdescriptors`
/// lists both versions with the latest last.
#[test]
fn test_wallet_sign_local_spends_every_stored_chain() {
    use bitcoin::bip32::DerivationPath;
    use keep_core::frost::taproot::{internal_key, TaprootTweak};
    use std::str::FromStr;

    let bin = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("frost-chains");
    assert_success(&KeepCmd::new(&bin).path(&vault).args(["init"]).run());
    let generated = KeepCmd::new(&bin)
        .path(&vault)
        .args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ])
        .run();
    assert_success(&generated);
    let npub = npub_in(&generated);
    let group = keep_core::keys::npub_to_bytes(&npub).unwrap();

    // A group migrating off the legacy chain: its shares carry their own
    // chaincode, v1 is the legacy wallet and v2 the wallet on its own chain.
    let (chaincode, v1, v2) = {
        let mut keep = keep_core::Keep::open(&vault).unwrap();
        keep.unlock(TEST_PASSWORD).unwrap();
        let chaincode = keep.frost_wallet_chaincode(&group).unwrap().unwrap();
        let version = |chaincode: &[u8; 32], version: u32| {
            let export = keep_bitcoin::DescriptorExport::from_frost_wallet(
                &group,
                chaincode,
                None,
                keep_bitcoin::Network::Regtest,
            )
            .unwrap();
            keep_core::WalletDescriptor {
                group_pubkey: group,
                external_descriptor: export.descriptor.clone(),
                internal_descriptor: export.internal_descriptor().unwrap(),
                network: "regtest".into(),
                created_at: 0,
                device_registrations: Vec::new(),
                policy_hash: [0; 32],
                version,
                previous_descriptor_hash: None,
                policy: None,
            }
        };
        let v1 = version(&keep_core::frost_bip32::legacy_chaincode(&group), 1);
        let v2 = version(&chaincode, 2);
        keep.store_wallet_descriptor(&v1).unwrap();
        keep.store_wallet_descriptor(&v2).unwrap();
        keep.lock();
        (chaincode, v1, v2)
    };
    assert!(v2.external_descriptor.starts_with("tr(["));
    assert!(!v2.external_descriptor.contains("86'"));

    let on_chain = |path: [u32; 2], origin: &str| {
        let key = internal_key(&group, &chaincode, &path).unwrap();
        let xonly = bitcoin::XOnlyPublicKey::from_slice(&key).unwrap();
        let fp = bitcoin::bip32::Fingerprint::from_str(
            &keep_bitcoin::DescriptorExport::pubkey_fingerprint(&group),
        )
        .unwrap();
        (
            TaprootTweak::default().script_pubkey(&key).unwrap(),
            xonly,
            (
                Vec::<bitcoin::taproot::TapLeafHash>::new(),
                (fp, DerivationPath::from_str(origin).unwrap()),
            ),
        )
    };
    // Input 0 is the legacy chain's /0/2, input 1 the other chain's /0/2.
    let mut psbt = frost_wallet_psbt(
        &group,
        &keep_core::frost_bip32::legacy_chaincode(&group),
        1,
        &[[0, 2], [0, 2]],
    );
    let (spk, key, origin) = on_chain([0, 2], "0/2");
    psbt.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey = spk;
    psbt.inputs[1].tap_internal_key = Some(key);
    psbt.inputs[1].tap_key_origins = [(key, origin)].into();

    let sign = |name: &str, psbt: &bitcoin::Psbt| {
        let file = dir.path().join(name);
        write_psbt(&file, psbt);
        let signed = dir.path().join(format!("{name}.signed"));
        let out = KeepCmd::new(&bin)
            .path(&vault)
            .args([
                "wallet",
                "sign",
                "--group",
                &npub,
                "--psbt",
                file.to_str().unwrap(),
                "-o",
                signed.to_str().unwrap(),
                "--local",
                "--any-network",
                "--yes",
            ])
            .run();
        (out, signed)
    };

    // The fixture's change is the legacy chain's /1/5: an older version's.
    let (out, signed) = sign("older-change.psbt", &psbt);
    assert_success(&out);
    assert!(output_contains(&out, "Signed 2 input(s)"));
    assert!(!output_contains(&out, "(change)"), "{out:?}");
    assert_eq!(signed_key_path_inputs(&read_psbt(&signed)), vec![0, 1]);

    let (spk, key, origin) = on_chain([1, 5], "1/5");
    psbt.unsigned_tx.output[1].script_pubkey = spk;
    psbt.outputs[1].tap_key_origins = [(key, origin)].into();
    let (out, signed) = sign("latest-change.psbt", &psbt);
    assert_success(&out);
    assert!(output_contains(&out, "(change)"), "{out:?}");
    assert_eq!(signed_key_path_inputs(&read_psbt(&signed)), vec![0, 1]);

    let out = KeepCmd::new(&bin)
        .path(&vault)
        .args(["signer", "--group", &npub, "getdescriptors"])
        .run();
    assert_success(&out);
    let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        reply["receive"],
        serde_json::json!([v1.external_descriptor, v2.external_descriptor])
    );
    assert_eq!(
        reply["internal"],
        serde_json::json!([v1.internal_descriptor, v2.internal_descriptor])
    );
}

/// `keep agent connect` refuses a vault secret in its environment, a token
/// file others can read and a socket not the gateway's, starts when the
/// gateway is not running yet, and never prints the token. It needs no vault,
/// home or configuration.
#[cfg(target_os = "linux")]
#[test]
fn test_agent_connect_refuses_before_sending_anything() {
    use std::os::unix::fs::PermissionsExt;

    let keep = require_binary!();
    let dir = TempDir::new().unwrap();
    let token = dir.path().join("token");
    let secret = format!("keep_agt_{}", "a".repeat(64));
    std::fs::write(&token, format!("{secret}\n")).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
    let missing = dir.path().join("missing").join("agent.sock");
    let me = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    };
    let bridge = |cmd: &mut Command, socket: &Path, gateway_uid: u32| {
        cmd.args(["agent", "connect", "--token-file"])
            .arg(&token)
            .arg("--socket")
            .arg(socket)
            .args(["--gateway-user", &gateway_uid.to_string()])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let connect = |cmd: &mut Command| bridge(cmd, &missing, me);
    let printed_nothing_secret = |output: &Output| {
        assert!(!output_contains(output, &secret), "the token was printed");
        assert!(
            !output_contains(output, TEST_PASSWORD),
            "the password was printed"
        );
    };
    let refused = |output: &Output, why: &str| {
        assert_failure(output);
        assert!(output_contains(output, why), "{why}: {output:?}");
        printed_nothing_secret(output);
    };

    // KeepCmd sets KEEP_PASSWORD.
    let output = KeepCmd::new(&keep)
        .args(["agent", "connect", "--token-file"])
        .args([&token])
        .run();
    refused(&output, "refusing to run with KEEP_PASSWORD");
    for var in [
        "KEEP_PASSWORD_FILE",
        "KEEP_NEW_PASSWORD",
        "KEEP_HIDDEN_PASSWORD",
        "KEEP_DURESS_PASSWORD",
        "KEEP_NSEC",
        "KEEP_STORAGE_KEY",
        "KEEP_STORAGE_KEY_FILE",
        "KEEP_WEB_AUTH_TOKEN",
        "KEEP_WEB_AUTH_TOKEN_FILE",
        "KEEP_STATE_IDENTITY",
        "KEEP_STATE_IDENTITY_FILE",
    ] {
        let mut cmd = Command::new(&keep);
        cmd.env_clear().env(var, TEST_PASSWORD);
        refused(&connect(&mut cmd), &format!("refusing to run with {var}"));
    }

    // A token pasted into any argument, even one clap would reject, is
    // refused and not repeated.
    let pasted_path = format!("/home/agent/{secret}");
    for args in [
        vec!["--token-file", &secret],
        vec!["--token-file", &pasted_path],
        vec!["--socket", &secret, "--token-file", "/nonexistent"],
        vec!["--gateway-user", &secret, "--token-file", "/nonexistent"],
        vec!["--path", &secret, "--token-file", "/nonexistent"],
        vec!["--token-file", "/nonexistent", &secret],
    ] {
        let mut bare = Command::new(&keep);
        bare.env_clear().args(["agent", "connect"]).args(&args);
        refused(&bare.output().unwrap(), "an argument holds an agent token");
    }

    let mut bare = Command::new(&keep);
    bare.env_clear();
    let output = connect(&mut bare);
    if me == 0 {
        refused(&output, "root can hold no gateway credential");
        return;
    }
    refused(&output, "readable by its owner alone");

    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    // A directory of another user's: refused before anything is sent.
    let mut bare = Command::new(&keep);
    bare.env_clear();
    let output = bridge(&mut bare, &dir.path().join("agent.sock"), me + 1);
    refused(&output, "connect to the gateway");
    assert!(output_contains(&output, "is owned by uid"), "{output:?}");

    // No gateway yet: the bridge starts, and stops when its input ends.
    let mut bare = Command::new(&keep);
    bare.env_clear();
    let output = connect(&mut bare);
    assert_success(&output);
    assert!(
        output_contains(&output, "is not reachable yet"),
        "{output:?}"
    );
    printed_nothing_secret(&output);
}

/// `keep gateway serve` never takes the vault password from KEEP_PASSWORD,
/// reads it only from a credential closed to other users, and without one
/// asks only on a terminal. It never prints the password.
#[cfg(target_os = "linux")]
#[test]
fn test_gateway_serve_takes_its_password_only_from_a_closed_credential() {
    use std::os::unix::fs::PermissionsExt;

    let keep = require_binary!();
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("vault");
    assert_success(
        &KeepCmd::new(&keep)
            .path(&vault)
            .args(["init", "--size", "10"])
            .run(),
    );
    let serve = |env: &[(&str, &Path)], password_env: bool| {
        let mut cmd = Command::new(&keep);
        cmd.env_clear().arg("--path").arg(&vault).args([
            "gateway",
            "serve",
            "--agent-socket",
            "/nonexistent/agent.sock",
            "--admin-socket",
            "/nonexistent-admin/admin.sock",
        ]);
        for (k, v) in env {
            cmd.env(k, v);
        }
        if password_env {
            cmd.env("KEEP_PASSWORD", TEST_PASSWORD);
        }
        cmd.stdin(Stdio::null()).output().unwrap()
    };
    let refused = |output: &Output, why: &str| {
        assert_failure(output);
        assert!(output_contains(output, why), "{why}: {output:?}");
        assert!(
            !output_contains(output, TEST_PASSWORD),
            "the password was printed"
        );
    };

    refused(
        &serve(&[], true),
        "never reads the vault password from KEEP_PASSWORD",
    );

    let me = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    };
    if me == 0 {
        refused(&serve(&[], false), "never root");
        return;
    }
    refused(&serve(&[], false), "no vault password");

    let creds = dir.path().join("creds");
    std::fs::create_dir(&creds).unwrap();
    let file = creds.join("vault-password");
    std::fs::write(&file, format!("{TEST_PASSWORD}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).unwrap();
    refused(
        &serve(&[("CREDENTIALS_DIRECTORY", &creds)], false),
        "closed to other users",
    );
    // Closed, it unlocks the vault and goes on to the sockets, which do not
    // exist here.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
    let output = serve(&[("CREDENTIALS_DIRECTORY", &creds)], false);
    refused(&output, "/nonexistent");
    assert!(!output_contains(&output, "Decryption failed"), "{output:?}");
}

/// An offline reset of the approvers runs only as the vault's owner, so no
/// file in the gateway's vault comes to belong to anyone else; root is no
/// exception.
#[cfg(target_os = "linux")]
#[test]
fn test_gateway_offline_reset_runs_only_as_the_vaults_owner() {
    use std::os::unix::fs::MetadataExt;

    let keep = require_binary!();
    let dir = TempDir::new().unwrap();
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    // A vault directory someone else owns: root makes one; anyone else is
    // pointed at one root owns.
    let vault = if me == 0 {
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        std::os::unix::fs::chown(&vault, Some(65534), Some(65534)).unwrap();
        vault
    } else {
        std::path::PathBuf::from("/")
    };
    let output = Command::new(&keep)
        .env_clear()
        .arg("--path")
        .arg(&vault)
        .args(["gateway", "approver", "reset", "--offline"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_failure(&output);
    assert!(
        output_contains(&output, "as the vault's owner"),
        "{output:?}"
    );
}

/// `keep gateway approver pair` without a terminal to confirm the
/// fingerprint on is refused before the gateway is asked for a session.
#[cfg(target_os = "linux")]
#[test]
fn test_gateway_pairing_needs_a_terminal_before_it_asks_the_gateway() {
    use std::os::unix::fs::MetadataExt;

    let keep = require_binary!();
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    let output = Command::new(&keep)
        .env_clear()
        .args(["--path", "/"])
        .args([
            "gateway",
            "approver",
            "pair",
            "--label",
            "Phone",
            "--admin-socket",
            "/nonexistent-admin/admin.sock",
            "--gateway-user",
            &me.to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_failure(&output);
    assert!(output_contains(&output, "on a terminal"), "{output:?}");
    assert!(!output_contains(&output, "admin socket"), "{output:?}");
}

/// `keep gateway channel-key new` writes the key only into a pipe, as 64
/// hex digits on one line, and the public key to stderr; `keep gateway
/// serve` with relays needs that key as a credential, and checks it as it
/// checks the password.
#[cfg(target_os = "linux")]
#[test]
fn test_gateway_channel_key_goes_only_to_a_pipe_and_approvals_need_it() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    let keep = require_binary!();
    let dir = TempDir::new().unwrap();
    // To a file, or nowhere: refused, nothing written.
    let file = dir.path().join("key");
    let output = Command::new(&keep)
        .env_clear()
        .args(["gateway", "channel-key", "new"])
        .stdout(std::fs::File::create(&file).unwrap())
        .output()
        .unwrap();
    assert_failure(&output);
    assert!(output_contains(&output, "only to a pipe"), "{output:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"");
    // Into a pipe.
    let mut child = Command::new(&keep)
        .env_clear()
        .args(["gateway", "channel-key", "new"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut key = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut key)
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_success(&output);
    let key = key.strip_suffix('\n').unwrap();
    assert_eq!(key.len(), 64);
    assert!(key.bytes().all(|b| b.is_ascii_hexdigit()));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("npub1"), "{stderr}");
    assert!(!stderr.contains(key), "the secret went to stderr");

    let me = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    };
    if me == 0 {
        return;
    }
    let vault = dir.path().join("vault");
    assert_success(
        &KeepCmd::new(&keep)
            .path(&vault)
            .args(["init", "--size", "10"])
            .run(),
    );
    let creds = dir.path().join("creds");
    std::fs::create_dir(&creds).unwrap();
    let password = creds.join("vault-password");
    std::fs::write(&password, format!("{TEST_PASSWORD}\n")).unwrap();
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).unwrap();
    let serve = || {
        Command::new(&keep)
            .env_clear()
            .env("CREDENTIALS_DIRECTORY", &creds)
            .arg("--path")
            .arg(&vault)
            .args([
                "gateway",
                "serve",
                "--agent-socket",
                "/nonexistent/agent.sock",
                "--admin-socket",
                "/nonexistent-admin/admin.sock",
                "--approval-relay",
                "wss://relay.example.com",
                "--relay-user",
                &me.to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let output = serve();
    assert_failure(&output);
    assert!(output_contains(&output, "channel-key"), "{output:?}");
    let channel = creds.join("channel-key");
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&channel, format!("{key}\n")).unwrap();
    std::fs::set_permissions(&channel, std::fs::Permissions::from_mode(0o644)).unwrap();
    let output = serve();
    assert_failure(&output);
    assert!(
        output_contains(&output, "closed to other users"),
        "{output:?}"
    );
    assert!(!output_contains(&output, key), "the key was printed");
    // The key is read only after the gateway's own refusals.
    let output = Command::new(&keep)
        .env_clear()
        .env("CREDENTIALS_DIRECTORY", &creds)
        .env("KEEP_PASSWORD", TEST_PASSWORD)
        .arg("--path")
        .arg(&vault)
        .args([
            "gateway",
            "serve",
            "--approval-relay",
            "wss://relay.example.com",
            "--relay-user",
            &me.to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_failure(&output);
    assert!(
        output_contains(&output, "never reads the vault password from KEEP_PASSWORD"),
        "{output:?}"
    );
    // Closed, the gateway goes on to its sockets, which do not exist here.
    std::fs::set_permissions(&channel, std::fs::Permissions::from_mode(0o400)).unwrap();
    let output = serve();
    assert_failure(&output);
    assert!(output_contains(&output, "/nonexistent"), "{output:?}");
    assert!(!output_contains(&output, key), "the key was printed");
}
