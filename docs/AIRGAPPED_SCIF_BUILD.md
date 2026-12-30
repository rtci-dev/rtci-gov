# Air-Gapped / SCIF Offline Build & Verification Runbook (`rtci` + `rtci-gov`)

`rtci` and `rtci-gov` contain **zero runtime telemetry**, **zero license-server callbacks**, and
build **100% offline** from a vendored source archive.

## 1. Prepare Transfer Bundle (Connected Staging Host)

```bash
# 1. Vendor all workspace crates including aws-lc-fips-sys C/assembly sources
cargo vendor --locked vendor/

# 2. Configure Cargo for offline vendored builds
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF

# 3. Package and hash for cross-domain / air-gap transfer (CNSA 2.0 SHA-384 + SHA-256)
tar -czf rtci-gov-scif-bundle.tar.gz Cargo.toml Cargo.lock .cargo/ vendor/ src/ docs/
sha384sum rtci-gov-scif-bundle.tar.gz > rtci-gov-scif-bundle.tar.gz.sha384
sha256sum rtci-gov-scif-bundle.tar.gz > rtci-gov-scif-bundle.tar.gz.sha256
```

## 2. Build & Verify Inside the Air-Gapped Enclave

Required pre-installed OS tools (zero network access): `rustc 1.92+`, `cargo`, `cmake`, `ninja`,
`go`, `perl`, and `cc`/`clang`.

```bash
# Verify integrity of transferred archive (SHA-384 required for CNSA 2.0)
sha384sum -c rtci-gov-scif-bundle.tar.gz.sha384
sha256sum -c rtci-gov-scif-bundle.tar.gz.sha256
tar -xzf rtci-gov-scif-bundle.tar.gz

# Build strictly offline with the FIPS 140-3 validated module boundary
cargo build --offline --locked --release \
    --no-default-features --features crypto-aws-lc-fips

# Run federal compliance test suite offline
cargo test --offline --locked \
    --no-default-features --features crypto-aws-lc-fips
```

## 3. Startup Verification Checklist

1. Call `FederalProfile::Cnsa20StrictPurePqc.verify_runtime_posture(provider.as_ref(), true)?` at
   process boot — fails closed if FIPS 140-3 mode is not active.
2. Load current DoD Root / Intermediate CA PEMs and signed CRLs into `DodPkiVerifier` with
   `.with_require_crl(true).with_enforce_crl_freshness(true)`.
3. Record the boot `SecurityEventKind::FipsPostCheck` and `SecurityEventKind::CbomExported` events
   into `AuditTrail` and forward NDJSON lines to your enclave SIEM.
