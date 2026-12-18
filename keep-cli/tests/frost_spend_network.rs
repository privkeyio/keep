// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

//! `keep wallet sign` over relays: a requester and a co-signer, each a real
//! `keep` process with one share, sign a key-path spend of the group's own
//! addresses against an in-process relay. Needs the `local-relay-tests`
//! feature, which lets the binary use a loopback ws:// relay.
#![cfg(feature = "local-relay-tests")]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use common::{
    frost_wallet_psbt, group_chaincode, npub_in, read_psbt, signed_key_path_inputs, write_psbt,
};
use tempfile::TempDir;

const PASSWORD: &str = "testpass123";

fn keep(vault: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keep"));
    cmd.arg("--path")
        .arg(vault)
        .env("KEEP_PASSWORD", PASSWORD)
        .stdin(Stdio::null());
    cmd
}

fn run(cmd: &mut Command) -> Output {
    let out = cmd.output().expect("run keep");
    assert!(
        out.status.success(),
        "{:?}\nstdout: {}\nstderr: {}",
        cmd,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// A co-signer serving share 2. `policy` is the key-path spend policy it
/// serves with, as the operator types it: the destinations every output must
/// pay and the most the spend may consume. `None` serves the default, which
/// refuses every spend.
struct CoSigner(Child);

impl CoSigner {
    fn start(
        vault: &Path,
        npub: &str,
        relay: &str,
        policy: Option<(&[String], u64, u64, u64)>,
    ) -> Self {
        let mut cmd = keep(vault);
        cmd.args([
            "frost",
            "network",
            "serve",
            "--group",
            npub,
            "--relay",
            relay,
            "--insecure-no-attestation",
        ])
        // Captured, not nulled: a serve that dies on its arguments would
        // otherwise show up only as the 60s sign timeout further down.
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        if let Some((destinations, max_sats, max_fee_sats, max_daily_sats)) = policy {
            for destination in destinations {
                cmd.args(["--key-spend-to", destination]);
            }
            cmd.args(["--key-spend-max-sats", &max_sats.to_string()]);
            cmd.args(["--key-spend-max-fee-sats", &max_fee_sats.to_string()]);
            cmd.args(["--key-spend-max-daily-sats", &max_daily_sats.to_string()]);
        }
        let mut child = cmd.spawn().expect("spawn serve");
        // A clap error exits immediately; a serving node does not exit at all.
        std::thread::sleep(std::time::Duration::from_millis(500));
        if let Ok(Some(status)) = child.try_wait() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                use std::io::Read;
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("serve exited with {status}: {stderr}");
        }
        // Drained for the rest of the test: the pipe holds about 64 KiB, and a
        // serve that filled it would block instead of co-signing.
        if let Some(mut pipe) = child.stderr.take() {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            });
        }
        Self(child)
    }
}

impl Drop for CoSigner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A 2-of-3 group with a regtest wallet descriptor: share 1 in `requester`,
/// share 2 imported into `cosigner`.
struct Group {
    requester: PathBuf,
    cosigner: PathBuf,
    npub: String,
    group: [u8; 32],
    chaincode: [u8; 32],
}

impl Group {
    /// A 2-of-3 group on its own random wallet chaincode, or on the legacy one
    /// when `legacy` is set.
    fn new(dir: &Path, legacy: bool) -> Self {
        let (requester, cosigner) = (dir.join("requester"), dir.join("cosigner"));
        run(keep(&requester).arg("init"));
        let mut generate = keep(&requester);
        generate.args([
            "frost",
            "generate",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--name",
            "g",
        ]);
        if legacy {
            generate.arg("--legacy-chaincode");
        }
        let generated = run(&mut generate);
        let npub = npub_in(&generated);
        let group = keep_core::keys::npub_to_bytes(&npub).unwrap();
        let chaincode = group_chaincode(&requester, PASSWORD, &group);
        assert_eq!(
            chaincode == keep_core::frost_bip32::legacy_chaincode(&group),
            legacy
        );
        run(keep(&requester).args([
            "wallet",
            "descriptor",
            "--group",
            &npub,
            "--network",
            "regtest",
        ]));

        let export =
            run(keep(&requester).args(["frost", "export", "--share", "2", "--group", &npub]));
        let export = String::from_utf8(export.stdout).unwrap();
        run(keep(&cosigner).arg("init"));
        let mut import = keep(&cosigner)
            .args(["frost", "import"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(import.stdin.take().unwrap(), "{}\n", export.trim()).unwrap();
        assert!(import.wait_with_output().unwrap().status.success());
        Self {
            requester,
            cosigner,
            npub,
            group,
            chaincode,
        }
    }
}

/// What the operator would put behind `--key-spend-to` and the caps for
/// exactly this spend: every output, the group's change included, as the
/// co-signer compares scripts and refuses any output it was not given; what
/// the spend consumes, its outputs plus the fee; and the fee.
fn exact_policy(spend: &bitcoin::Psbt) -> (Vec<String>, u64, u64) {
    let destinations = spend
        .unsigned_tx
        .output
        .iter()
        .map(|o| {
            bitcoin::Address::from_script(&o.script_pubkey, bitcoin::Network::Regtest)
                .expect("each output must render as an address")
                .to_string()
        })
        .collect();
    let consumed = spend
        .inputs
        .iter()
        .map(|i| i.witness_utxo.as_ref().unwrap().value.to_sat())
        .sum::<u64>();
    let paid = spend
        .unsigned_tx
        .output
        .iter()
        .map(|o| o.value.to_sat())
        .sum::<u64>();
    // The fixture is not fee-realistic: three 100 000 sat inputs pay out
    // 99 000, so the operator has to allow the 201 000 sat remainder for it to
    // be co-signed at all.
    (destinations, consumed, consumed - paid)
}

#[tokio::test(flavor = "multi_thread")]
async fn wallet_sign_spends_with_a_co_signer_that_opts_in() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let relay = common::start_mock_relay().await;
    let relay_url = relay.url().await.to_string();
    let dir = TempDir::new().unwrap();
    let Group {
        requester,
        cosigner,
        npub,
        group,
        chaincode,
    } = Group::new(dir.path(), false);

    let psbt_file = dir.path().join("spend.psbt");
    let spend = frost_wallet_psbt(&group, &chaincode, 1, &[[0, 2], [1, 4]]);
    let (destinations, consumed, fee) = exact_policy(&spend);
    write_psbt(&psbt_file, &spend);
    let sign = |output: &Path| {
        let mut cmd = keep(&requester);
        cmd.args([
            "wallet",
            "sign",
            "--group",
            &npub,
            "--psbt",
            psbt_file.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
            "--relay",
            &relay_url,
            "--share",
            "1",
            "--timeout",
            "60",
            "--any-network",
            "--yes",
        ]);
        cmd.output().expect("run wallet sign")
    };

    {
        let _co_signer = CoSigner::start(
            &cosigner,
            &npub,
            &relay_url,
            // The daily total has room for this spend and no more.
            Some((&destinations, consumed, fee, consumed)),
        );
        let signed = dir.path().join("signed.psbt");
        let out = sign(&signed);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(signed_key_path_inputs(&read_psbt(&signed)), vec![0, 1]);
    }

    let _co_signer = CoSigner::start(&cosigner, &npub, &relay_url, None);
    let refused = dir.path().join("refused.psbt");
    let out = sign(&refused);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a co-signer that has not opted in must refuse"
    );
    assert!(
        stderr.contains("does not approve key-path spends"),
        "{stderr}"
    );
    assert!(!refused.exists());
}

/// Stores `version` in the vault at `vault`.
fn store_version(vault: &Path, version: &keep_core::wallet::WalletDescriptor) {
    let mut keep = keep_core::Keep::open(vault).unwrap();
    keep.unlock(PASSWORD).unwrap();
    keep.store_wallet_descriptor(version).unwrap();
    keep.lock();
}

/// A PSBT whose input 0 spends the group's legacy chain at `/0/2` and whose
/// input 1 spends `chaincode`'s chain at `/0/2`, with a bare origin.
fn two_chain_psbt(group: &[u8; 32], chaincode: &[u8; 32]) -> bitcoin::Psbt {
    use bitcoin::bip32::{DerivationPath, Fingerprint};
    use keep_core::frost::taproot::{internal_key, TaprootTweak};
    use std::str::FromStr;

    let legacy = keep_core::frost_bip32::legacy_chaincode(group);
    let mut psbt = frost_wallet_psbt(group, &legacy, 1, &[[0, 2], [0, 2]]);
    let key = internal_key(group, chaincode, &[0, 2]).unwrap();
    let xonly = bitcoin::XOnlyPublicKey::from_slice(&key).unwrap();
    let fp =
        Fingerprint::from_str(&keep_bitcoin::DescriptorExport::pubkey_fingerprint(group)).unwrap();
    psbt.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey =
        TaprootTweak::default().script_pubkey(&key).unwrap();
    psbt.inputs[1].tap_internal_key = Some(xonly);
    psbt.inputs[1].tap_key_origins = [(
        xonly,
        (vec![], (fp, DerivationPath::from_str("0/2").unwrap())),
    )]
    .into();
    psbt
}

/// A group moving off the legacy chain, its shares on their own chaincode and
/// its stored versions on the legacy chain then on its own, signs a PSBT
/// spending both chains over the network. A co-signer without the legacy
/// version stored refuses it and says why, and once it stores the versions it
/// co-signs both inputs.
#[tokio::test(flavor = "multi_thread")]
async fn wallet_sign_spends_every_stored_chain_over_the_network() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let relay = common::start_mock_relay().await;
    let relay_url = relay.url().await.to_string();
    let dir = TempDir::new().unwrap();
    let Group {
        requester,
        cosigner,
        npub,
        group,
        chaincode,
    } = Group::new(dir.path(), false);

    let (v1, v2) = {
        let mut keep = keep_core::Keep::open(&requester).unwrap();
        keep.unlock(PASSWORD).unwrap();
        let own = keep.get_wallet_descriptor(&group).unwrap().unwrap();
        keep.delete_wallet_descriptor(&group).unwrap();
        keep.lock();
        let export = keep_bitcoin::DescriptorExport::from_frost_wallet(
            &group,
            &keep_core::frost_bip32::legacy_chaincode(&group),
            None,
            keep_bitcoin::Network::Regtest,
        )
        .unwrap();
        let mut v1 = own.clone();
        v1.external_descriptor = export.descriptor.clone();
        v1.internal_descriptor = export.internal_descriptor().unwrap();
        let mut v2 = own;
        v2.version = v1.version + 1;
        (v1, v2)
    };
    store_version(&requester, &v1);
    store_version(&requester, &v2);

    let psbt_file = dir.path().join("two-chains.psbt");
    let spend = two_chain_psbt(&group, &chaincode);
    let (destinations, consumed, fee) = exact_policy(&spend);
    write_psbt(&psbt_file, &spend);
    let sign = |output: &Path| {
        let mut cmd = keep(&requester);
        cmd.args([
            "wallet",
            "sign",
            "--group",
            &npub,
            "--psbt",
            psbt_file.to_str().unwrap(),
            "-o",
            output.to_str().unwrap(),
            "--relay",
            &relay_url,
            "--share",
            "1",
            "--timeout",
            "60",
            "--any-network",
            "--yes",
        ]);
        cmd.output().expect("run wallet sign")
    };
    let policy = Some((destinations.as_slice(), consumed, fee, consumed * 2));

    {
        let _co_signer = CoSigner::start(&cosigner, &npub, &relay_url, policy);
        let refused = dir.path().join("refused.psbt");
        let out = sign(&refused);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "the co-signer lacks the chain");
        assert!(
            stderr.contains("wallet chain not available on this co-signer")
                && stderr.contains("(peer 2)"),
            "{stderr}"
        );
        assert!(!refused.exists());
    }

    store_version(&cosigner, &v1);
    store_version(&cosigner, &v2);
    let _co_signer = CoSigner::start(&cosigner, &npub, &relay_url, policy);
    let signed = dir.path().join("signed.psbt");
    let out = sign(&signed);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(signed_key_path_inputs(&read_psbt(&signed)), vec![0, 1]);
}

/// `keep signer` as Bitcoin Knots runs it with `-signer=`: it lists the group,
/// hands over the stored descriptors, refuses another chain or fingerprint, and
/// answers `signtx` on standard input with a PSBT signed through a co-signer on
/// the relay.
#[tokio::test(flavor = "multi_thread")]
async fn signer_answers_the_external_signer_protocol() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
    let relay = common::start_mock_relay().await;
    let relay_url = relay.url().await.to_string();
    let dir = TempDir::new().unwrap();
    let Group {
        requester,
        cosigner,
        npub,
        group,
        chaincode,
    } = Group::new(dir.path(), false);
    let signer = |extra: &[&str]| {
        let mut cmd = keep(&requester);
        cmd.args([
            "signer",
            "--group",
            &npub,
            "--relay",
            &relay_url,
            "--share",
            "1",
            "--any-network",
        ])
        .args(extra);
        cmd
    };
    let json = |out: Output| -> serde_json::Value {
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "stdout must be JSON alone ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        })
    };

    let listed = json(run(&mut signer(&["enumerate"])));
    let fingerprint = listed[0]["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(fingerprint.len(), 8, "{listed}");

    let node = ["--fingerprint", fingerprint.as_str(), "--chain", "regtest"];
    let descriptors = json(run(signer(&node).args([
        "getdescriptors",
        "--account",
        "0",
    ])));
    let shown = run(keep(&requester).args(["wallet", "show", "--group", &npub]));
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&shown.stdout),
        String::from_utf8_lossy(&shown.stderr)
    );
    let receive = descriptors["receive"][0].as_str().unwrap();
    let internal = descriptors["internal"][0].as_str().unwrap();
    assert!(shown.contains(receive), "{receive} not in {shown}");
    assert!(shown.contains(internal), "{internal} not in {shown}");
    assert!(receive.contains(&format!("[{fingerprint}")), "{receive}");

    for (refused, reason) in [
        (
            ["--fingerprint", fingerprint.as_str(), "--chain", "main"],
            "wallet is on regtest",
        ),
        (
            ["--fingerprint", "00000001", "--chain", "regtest"],
            "not 00000001",
        ),
    ] {
        let out = signer(&refused).arg("getdescriptors").output().unwrap();
        assert!(!out.status.success(), "{refused:?} must be refused");
        assert!(out.stdout.is_empty(), "{refused:?} printed a reply");
        // The node reports only the first line of standard error.
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or_default();
        assert!(
            first.contains(reason),
            "first stderr line {first:?} of {stderr:?}"
        );
    }

    let spend = frost_wallet_psbt(&group, &chaincode, 1, &[[0, 2], [1, 4]]);
    let (destinations, consumed, fee) = exact_policy(&spend);
    let send_signtx = |mut cmd: Command| {
        let mut child = cmd
            .args(["--timeout", "60", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // As the node writes it: one line with no newline at the end.
        write!(
            child.stdin.take().unwrap(),
            "signtx {}",
            keep_bitcoin::psbt::serialize_psbt_base64(&spend)
        )
        .unwrap();
        child.wait_with_output().unwrap()
    };
    let signtx = || {
        let mut cmd = signer(&[]);
        cmd.args(node);
        send_signtx(cmd)
    };
    let refused_first_line = |out: Output, reason: &str| {
        assert!(!out.status.success(), "{reason}: must be refused");
        assert!(out.stdout.is_empty(), "{reason}: a refusal printed a reply");
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let first = stderr.lines().next().unwrap_or_default();
        assert!(
            first.contains(reason),
            "first stderr line {first:?} of {stderr:?}"
        );
    };

    // Refused before any co-signer is asked: another chain, and a test-network
    // wallet without --any-network, as its signatures spend mainnet coins too.
    let mut on_main = signer(&[]);
    on_main.args(["--fingerprint", &fingerprint, "--chain", "main"]);
    refused_first_line(send_signtx(on_main), "wallet is on regtest");
    let mut no_any_network = keep(&requester);
    no_any_network.args(["signer", "--group", &npub, "--relay", &relay_url]);
    no_any_network.args(node);
    refused_first_line(send_signtx(no_any_network), "--any-network");

    // The password from an owner-only file, with none in the environment.
    let password_file = dir.path().join("password");
    std::fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
    let from_file = |mode: u32| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut cmd = signer(&node);
        cmd.env_remove("KEEP_PASSWORD")
            .arg("--password-file")
            .arg(&password_file)
            .args(["getdescriptors", "--account", "0"]);
        cmd.output().unwrap()
    };
    let read = from_file(0o600);
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert_eq!(json(read)["receive"][0], descriptors["receive"][0]);
    refused_first_line(from_file(0o644), "chmod 600");

    let co_signer = CoSigner::start(
        &cosigner,
        &npub,
        &relay_url,
        Some((&destinations, consumed, fee, consumed)),
    );
    let out = signtx();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reply = json(out);
    let signed = keep_bitcoin::psbt::parse_psbt_base64(reply["psbt"].as_str().unwrap()).unwrap();
    assert_eq!(signed_key_path_inputs(&signed), vec![0, 1]);
    drop(co_signer);

    let _co_signer = CoSigner::start(&cosigner, &npub, &relay_url, None);
    refused_first_line(signtx(), "does not approve key-path spends");
}
