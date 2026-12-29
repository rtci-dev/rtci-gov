# NIST SP 800-53 Rev. 5 & DoD STIG Control Mapping (`rtci` + `rtci-gov`)

| Control ID | Control Title | Implementation in `rtci` + `rtci-gov` | Verification / Artifact |
| --- | --- | --- | --- |
| **AC-17(2)** | Remote Access — Protection of Confidentiality & Integrity Using Encryption | DTLS 1.3 (`TLS_AES_256_GCM_SHA384`), DTLS-SRTP (`SRTP_AEAD_AES_256_GCM`), `turns:` TLS 1.3 | `tests/cnsa_2_0_compliance_rtc2rtc.rs` |
| **AU-2 / AU-3** | Event Logging & Content of Audit Records | `rtci_gov::audit::AuditTrail` & `SecurityAuditEvent` (timestamp, sequence, service, peer identity, outcome, DTLS channel binding SHA-384 digest) | `rtci-gov/tests/federal_compliance.rs` |
| **AU-9** | Protection of Audit Information | SHA-384 cryptographic hash chain (`prev_hash` → `entry_hash`) verifiable offline via `AuditTrail::verify_ndjson_chain` | `audit_trail_detects_tampering` |
| **CM-8** | System Component Inventory | Release-attached CycloneDX 1.5 SBOM + CycloneDX 1.6 CBOM + runtime `rtci_gov::cbom::export_runtime_cbom` | `scripts/generate-cbom.py`, `rtci-cbom.cdx.json` |
| **IA-3** | Device Identification and Authentication | Mutual FIPS 204 `ML-DSA-87` DTLS 1.3 certs, `rtci-turn` `TlsServerConfig::with_client_ca_pem_path` (mTLS), `Server::with_require_sha256_auth(true)` | `turn_tls_mtls_requires_trusted_client_certificate`, `require_sha256_auth` |
| **IA-5(2)** | Public Key-Based Authentication (PKI & Revocation) | `rtci_gov::pki::DodPkiVerifier` — DoD Root/Intermediate CA verification, signed CRL enforcement with `nextUpdate` freshness, pluggable fail-closed OCSP | `dod_pki_verifies_valid_and_rejects_revoked_or_stale_crl` |
| **SC-8 / SC-8(1)** | Transmission Confidentiality and Integrity | DTLS 1.3 + SRTP AES-256-GCM + SFrame `AES_256_GCM_SHA512_128` + `turns:` TLS 1.3 | Downgrade-refusal matrix in `rtci` |
| **SC-12** | Cryptographic Key Establishment and Management | Pure FIPS 203 `ML-KEM-1024` (`0x0202`) & hybrid `SecP384r1MLKEM1024` (`0x11ED`); heap & stack key erasure verified by `rtci-dtls/tests/key_residue.rs` | `docs/key-erasure.md` |
| **SC-13** | Cryptographic Protection | `crypto-aws-lc-fips` CMVP FIPS 140-3 module + fail-closed `with_require_fips(true)` + `FederalProfile::verify_runtime_posture` | `config_builder_require_fips_fails_closed_when_not_fips` |
| **SA-11** | Developer Testing and Evaluation | 193 Lean 4 proofs (`0 sorry`), 184 fuzz targets, 52 historical WebRTC CVE regression tests, deterministic sans-I/O testing | `formal/lean/`, `fuzz/`, `tests/cve_regression.rs` |
| **SI-16** | Memory Protection | Pure Rust memory safety, `#![forbid(unsafe_code)]` across protocol crates & `rtci-gov`, Miri/ASan/UBSan | `docs/memory-safety.md` |
