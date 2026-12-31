# Reproducible Builds

Reproducible builds allow anyone to verify that a binary was built from a specific source commit.

The Linux x86_64 release binaries (`keep`, `keep-desktop` and `keep-web`) are built this way. The macOS and Windows binaries are built on GitHub's macOS and Windows runners and are not reproducible.

## Requirements

- Docker
- just (optional, for convenience commands)

## Build Environment

| Component | Version |
|-----------|---------|
| Rust | 1.89.0 |
| Base Image | `rust:1.89.0-slim-bookworm`, pinned by digest in `Dockerfile.reproducible` |
| Build Flags | `-C strip=symbols -C codegen-units=1` |
| `SOURCE_DATE_EPOCH` | `0` unless passed as a build argument |

## Building

```bash
# Using just
just build-reproducible

# Or directly with Docker
docker build -f Dockerfile.reproducible -o type=local,dest=./dist .
```

The binaries are written to `dist/keep`, `dist/keep-desktop` and `dist/keep-web`.

## Verification

### Verify a release

Verify the release tag with the maintainer's public key, obtained and fingerprint-checked from a source independent of the release, then check it out, build, and compare against the `SHA256SUMS` attached to the release. Release artifacts are renamed, so `dist/keep` corresponds to `keep-linux-x86_64`, `dist/keep-desktop` to `keep-desktop-linux-x86_64`, and `dist/keep-web` to `keep-web-linux-x86_64`. Set `FPR` to the fingerprint you checked, so a tag signed by any other key in your keyring fails. Run it with `SHA256SUMS` and the three downloaded Linux release binaries in the repository root, so each release binary and its rebuild are both checked against the manifest. It stops at the first failure and prints the final line only when the tag signature and all six files check out.

```bash
(
  set -e
  FPR=<maintainer key fingerprint>
  [ ${#FPR} -eq 40 ]
  git verify-tag --raw vX.Y.Z 2>&1 | grep -q "^\[GNUPG:\] VALIDSIG .*$FPR"
  git checkout --detach refs/tags/vX.Y.Z
  docker build -f Dockerfile.reproducible -o type=local,dest=./dist .
  for f in keep keep-desktop keep-web; do
    grep -qx "$(sha256sum < "dist/$f" | cut -d' ' -f1)  $f-linux-x86_64" SHA256SUMS
    grep -x "[0-9a-f]\{64\}  $f-linux-x86_64" SHA256SUMS | sha256sum --quiet -c
  done
  echo "Tag signed by $FPR and all three rebuilds match the release binaries"
)
```

### Verify two builds match

```bash
just verify-reproducible
```

### Verify against an expected hash

```bash
just verify-sha <expected_sha256_hash>
```

Both `just` recipes compare `dist/keep` only.

## Technical Details

Reproducibility is achieved through:

1. **Pinned Rust version** via `rust-toolchain.toml` and the digest-pinned Docker base image
2. **Locked dependencies** via `Cargo.lock` and `--locked`
3. **Stripped symbols** removing non-deterministic debug info
4. **Single codegen unit** ensuring consistent compilation order
5. **Fixed `SOURCE_DATE_EPOCH`** for deterministic embedded timestamps

The Debian packages are built by `contrib/debian/Dockerfile`, whose compile stage mirrors `Dockerfile.reproducible` (same base image, flags and epoch 0), so the `keep` and `keep-web` binaries inside them are meant to be bit-identical to the published Linux binaries. Only the package metadata differs. The release workflow passes the tagged commit's time as `SOURCE_DATE_EPOCH` for it, and a build that does not pass it stamps the current time instead.

## CI Verification

Every push to `main` builds the image twice, the second time with `--no-cache`, and fails if `keep`, `keep-desktop` or `keep-web` differ between the two builds. A pull request builds it once, and only when it changes a `Cargo.toml` or `Cargo.lock`, a top-level `Dockerfile*`, `.dockerignore`, `LICENSE`, anything under `contrib/` or `keep-web/ui/`, `rust-toolchain*`, or `.github/workflows/ci.yml` (the `release-inputs` job in that file). A pull request that changes only Rust source does not build the image, so a source change that breaks it is caught on `main`, and a pull request never checks reproducibility itself.
