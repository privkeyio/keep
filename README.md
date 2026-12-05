<div align="center">

# Keep

*Self-custodial key management for Nostr and Bitcoin.*

</div>

## About

Keep is an encrypted vault for Nostr and Bitcoin keys. It stores keys locally with strong encryption, signs remotely via NIP-46 without exposing private keys, and supports FROST threshold signatures so no single device ever holds enough to spend.

Keep runs as a CLI, a desktop app (Linux/macOS/Windows), a mobile library (Android/iOS via UniFFI), a StartOS service for always-on FROST co-signing, or inside AWS Nitro Enclaves for hardware-isolated signing. FROST shares can be distributed across phones, hardware signers, StartOS boxes, and cloud enclaves, then coordinated over Nostr relays for multisig signing.

## Ecosystem

| Repo | Lang | Role |
|------|------|------|
| this repo | Rust | Encrypted vault, CLI, desktop app, Nitro Enclave signing, and [`keep-web`](keep-web) headless co-signer |
| [keep-android](https://github.com/privkeyio/keep-android) | Kotlin | FROST mobile signer with NIP-55 and NIP-46 |
| [keep-esp32](https://github.com/privkeyio/keep-esp32) | C | Air-gapped ESP32-S3 hardware signer |
| [keep-node](https://github.com/privkeyio/keep-node) | Nix | Self-sovereign NixOS security appliance with threshold-OPRF boot unlock |
| [keep-startos](https://github.com/start9-community/keep-startos) | TypeScript | Always-on FROST co-signer node packaging |

## Features

- **Encrypted vault**: Argon2id + XChaCha20-Poly1305, keys zeroized in RAM
- **Remote signing**: NIP-46 bunker mode for any compatible Nostr client
- **Threshold signatures**: FROST t-of-n key splitting with distributed key generation (DKG)
- **Network signing**: Coordinate FROST signing across devices over Nostr relays
- **Threshold vault unlock**: Reconstruct a disk-encryption key at boot from a t-of-n OPRF quorum across TPM-attested holders (powers [keep-node](https://github.com/privkeyio/keep-node))
- **Encrypted secrets store**: Keep key-adjacent secrets (BIP39 passphrases, exchange API keys, recovery codes) in the same vault; optionally **threshold-seal** a secret so its value can only be revealed by a t-of-n OPRF quorum, never from a single device
- **Bitcoin**: BIP-86 Taproot addresses, PSBT signing, wallet descriptor coordination
- **Enclaves**: AWS Nitro Enclave signing with attestation-based KMS
- **Agent SDK**: Constrained signing sessions for AI agents (Python, TypeScript, MCP)
- **Hidden volumes**: Plausibly deniable storage, cryptographically undetectable
- **Desktop app**: Iced GUI with system tray, QR scanning, NIP-49 import/export

## Multisig Security & No Single Point of Failure

**The baseline.** 2-of-3 multisig is the common standard for serious self-custody and business treasuries. Three keys sit on separate devices, in separate places, or with separate people. Any two can sign, so losing one is recoverable and stealing one is not enough.

**How Keep does it.** Keep uses [FROST](https://www.rfc-editor.org/rfc/rfc9591) threshold Schnorr signatures (RFC 9591) over secp256k1, through the Zcash Foundation's `frost-secp256k1-tr` ciphersuite. Two of three shares together produce one ordinary [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) signature for a [Taproot](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) key-path spend. Script multisig (P2WSH with `OP_CHECKMULTISIG`) puts every public key and two signatures on chain. A FROST key-path spend carries one signature, so it is smaller and on chain it looks like any single-sig Taproot spend. When the group is created with distributed key generation (`keep frost network dkg`), the full private key is never computed on any device.

**No single point of failure** means no single device, server, person, relay, or provider can lose the funds or expose the keys on its own. Each share sits in its own encrypted vault. Nostr relays carry only end-to-end encrypted, signed coordination messages (see [Relay Trust](docs/SECURITY.md#relay-trust)), and you can use several relays or run your own. Keep needs no PrivKey server.

**Standards.** Keep works with:

- [PSBT](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki) (BIP-174)
- `tr()` output descriptors ([BIP-380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)/[386](https://github.com/bitcoin/bips/blob/master/bip-0386.mediawiki)), with [BIP-86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) derivation and [BIP-389](https://github.com/bitcoin/bips/blob/master/bip-0389.mediawiki) multipath
- [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md) remote signing
- `keep signer`, an external signer for Bitcoin Knots and Core (`-signer=`)

**Recovery.** If one device is lost, the other two can still sign. Move the funds to a new group and treat the lost share as exposed. Keep cannot yet replace a single share in place: `keep frost refresh` needs every share. Wallets can also add timelocked recovery tiers (`--recovery '2of3@6mo'`). Each tier is a Taproot script leaf, `and_v(v:older(n),multi_a(...))`, under the FROST group key, and it becomes spendable only after the timelock. See [Wallet Descriptor Coordination](docs/USAGE.md#wallet-descriptor-coordination).

| | Single-sig hardware wallet | Script multisig 2-of-3 (P2WSH) | Keep FROST 2-of-3 |
|---|---|---|---|
| Single point of failure | Yes: the device or its seed backup | No | No |
| On-chain privacy | Looks like single-sig | Reveals the 2-of-3 script and all keys | Looks like single-sig Taproot |
| Transaction size per input | Small (one sig) | Largest (3 keys + 2 sigs) | Same as single-sig Taproot (one sig) |
| Full key ever in one place | Yes (on the device) | No: three separate keys | No with DKG. Yes, briefly, with trusted-dealer `frost generate` or `frost split` |
| Recover from one lost device | Only from the seed backup | Yes, if the descriptor/xpubs are backed up | Yes, the remaining 2 sign; move funds to a new group |

The threat model for shares (copied shares, exports, splitting) is in [`docs/SECURITY.md`](docs/SECURITY.md#frost-threat-model).

## Quick Start

Install the CLI (Rust 1.89+):

```bash
cargo install --git https://github.com/privkeyio/keep keep-cli
```

Building needs `pkg-config` and `libudev` (Linux); see [`BUILD.md`](BUILD.md) for the full
per-platform dependency list.

Or build from a clone:

```bash
git clone https://github.com/privkeyio/keep
cd keep
cargo install --path keep-cli
```

Then:

```bash
keep init                     # Create encrypted vault (prompts for a password)
keep generate --name main     # Generate a new Nostr key
keep serve --relay wss://bucket.coracle.social  # Start remote signer
```

Keys are stored encrypted at `~/.keep` (override with `KEEP_HOME` or `--path`). Set
`KEEP_PASSWORD` to skip the interactive unlock prompt in scripts. Back up your vault with
`keep backup`; see [`docs/USAGE.md`](docs/USAGE.md) for the full CLI reference, FROST
setup, Bitcoin commands, and more.

## Documentation

| Doc | Covers |
|-----|--------|
| [`docs/USAGE.md`](docs/USAGE.md) | CLI reference, FROST, Bitcoin, agents, hidden volumes, troubleshooting |
| [`keep-web/README.md`](keep-web/README.md) | Self-hosting the headless co-signer (config, auth, API) |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Cryptography and threat model |
| [`docs/ENCLAVE.md`](docs/ENCLAVE.md) | AWS Nitro Enclave deployment |
| [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md) | Threshold-signed releases |
| [`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md) | Reproducible builds |
| [`BUILD.md`](BUILD.md) | Building from source, system dependencies |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contributing guidelines |

## Development

```bash
cargo build --release   # Build
cargo test              # Test
cargo clippy            # Lint
```

Minimum Supported Rust Version: **1.89**.

## Security

Pure Rust. Most crates set `#![forbid(unsafe_code)]`. Four deny it instead, each for a specific reason. They are `keep-core` (the `mlock`-backed secret buffers and the RDRAND entropy probe), `keep-cli` (Windows file-ACL calls), the Nitro enclave binary (its `mlock`-backed key buffers), and `keep-agent-ts` (the `napi` macro expands to code that `forbid` rejects). `keep-approval` sets neither and holds no unsafe code. Keys are derived with Argon2id, encrypted with XChaCha20-Poly1305, protected in RAM with Ascon-AEAD128, and locked with mlock(2). FROST uses BIP-340 Schnorr signatures. See [`docs/SECURITY.md`](docs/SECURITY.md) for details.

Keep can threshold-sign software releases with a FROST-Ed25519 group (minisign-compatible), so no single maintainer holds the signing key. See [`docs/RELEASE_SIGNING.md`](docs/RELEASE_SIGNING.md).

## Status

Keep is pre-1.0 and under active development. Public APIs and on-disk formats may change between releases, so pin a version if you build on it. The cryptography has had internal review but no independent third-party audit yet. Use at your own risk, and don't secure more than you can afford to lose.

## License

[MIT](LICENSE)
