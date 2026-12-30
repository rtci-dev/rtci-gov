# NIST SP 800-53 Rev. 5 & DoD STIG Control Mapping (`rtci` + `rtci-gov`)

| Control ID | Control Title | Implementation in `rtci` + `rtci-gov` | Verification / Artifact |
| --- | --- | --- | --- |
| **AC-17(2)** | Remote Access — Protection of Confidentiality & Integrity Using Encryption | DTLS 1.3 (`TLS_AES_256_GCM_SHA384`), DTLS-SRTP (`SRTP_AEAD_AES_256_GCM`), `turns:` TLS 1.3 | `tests/cnsa_2_0_compliance_rtc2rtc.rs` |
| **AU-2 / AU-3** | Event Logging & Content of Audit Records | `rtci_gov::audit::AuditTrail` & `SecurityAuditEvent` (timestamp, sequence, service, peer identity, outcome, DTLS channel binding SHA-384 digest) | `rtci-gov/tests/federal_compliance.rs` |
| **AU-9** | Protection of Audit Information | SHA-384 cryptographic hash chain (`prev_hash` → `entry_hash`) verifiable offline via `AuditTrail::verify_ndjson_chain`, persistent across restarts via `AuditTrail::resume_from_chain` | `audit_trail_chains_sha384_and_detects_tampering` |
| **CM-8 / SR-4** | System Component Inventory & Provenance | Release-attached CycloneDX 1.5 SBOM + CycloneDX 1.6 CBOM + CycloneDX 1.6 VEX (`rtci-vex.cdx.json`) + `SHA384SUMS` + SLSA v1 provenance + runtime `rtci_gov::cbom::export_runtime_cbom` | `scripts/generate-cbom.py`, `scripts/generate-vex.py`, `rtci-cbom.cdx.json`, `rtci-vex.cdx.json` |
| **IA-3** | Device Identification and Authentication | Mutual FIPS 204 `ML-DSA-87` DTLS 1.3 certs, `rtci-turn` `TlsServerConfig::with_client_ca_pem_path` + `with_client_crl_pem_path` (mTLS+CRL), `Server::with_require_sha256_auth(true)` + `FederalProfile::apply_to_turn_client` (SHA-256-only) | `turn_tls_mtls_rejects_revoked_client_certificate_via_crl`, `require_sha256_auth` |
| **IA-5(2)** | Public Key-Based Authentication (PKI & Revocation) | `rtci_gov::pki::DodPkiVerifier` — multi-tier DoD Root → Intermediate CA → Leaf chain verification, RFC 5280 `BasicConstraints`/`pathLenConstraint`/`KeyUsage`/`ExtendedKeyUsage`, SPKI CNSA 2.0 strength enforcement, signed CRL freshness, fail-closed OCSP, 1-call `into_dtls_verify_callback` | `dod_pki_verifies_multi_tier_chain_and_enforces_rfc5280_constraints` |
| **SC-7 / OMB M-21-07** | Boundary Protection & IPv6-Only Mandate | Native IPv6-only & dual-stack ICE/STUN/TURN/eBPF XDP + `FederalProfile::scif_relay_only_ice_config` (`RTCIceTransportPolicy::Relay` — zero enclave LAN IP leakage) | `FederalProfile::scif_relay_only_ice_config` |
| **SC-8 / SC-8(1)** | Transmission Confidentiality and Integrity | DTLS 1.3 (`TLS_AES_256_GCM_SHA384`) + SRTP `SRTP_AEAD_AES_256_GCM` + SFrame `AES_256_GCM_SHA512_128` + `turns:` TLS 1.3 strict CNSA 2.0 `kx_groups` (excludes `X25519MLKEM768`) | Downgrade-refusal matrix in `rtci` |
| **SC-12** | Cryptographic Key Establishment and Management | Pure FIPS 203 `ML-KEM-1024` (`0x0202`) & hybrid `SecP384r1MLKEM1024` (`0x11ED`); heap & stack key erasure verified by `rtci-dtls/tests/key_residue.rs` | `docs/key-erasure.md` |
| **SC-13** | Cryptographic Protection | `crypto-aws-lc-fips` CMVP FIPS 140-3 module + fail-closed `with_require_fips(true)` + `FederalProfile::verify_runtime_posture` (CI-verified under `crypto-aws-lc-fips`) | `config_builder_require_fips_fails_closed_when_not_fips`, `fips` CI job |
| **SA-11** | Developer Testing and Evaluation | 193 Lean 4 proofs (`0 sorry`), 184 fuzz targets, 52 historical WebRTC CVE regression tests, deterministic sans-I/O testing | `formal/lean/`, `fuzz/`, `tests/cve_regression.rs` |
| **SI-16** | Memory Protection | Pure Rust memory safety, `#![forbid(unsafe_code)]` across protocol crates & `rtci-gov`, Miri/ASan/UBSan | `docs/memory-safety.md` |

## Auditor Note: RFC 8445 ICE STUN `MESSAGE-INTEGRITY` (HMAC-SHA1)

WebRTC ICE connectivity checks (RFC 8445) mandate HMAC-SHA1 `MESSAGE-INTEGRITY` on STUN Binding
checks. Under **NIST SP 800-131A Rev. 2**, HMAC-SHA1 remains approved for keyed message
authentication (unlike collision-sensitive SHA-1 digital signatures, which `rtci` and `rtci-gov`
strictly reject). When deployed with `FederalProfile::scif_relay_only_ice_config` over `turns:`
(TLS 1.3 `TLS_AES_256_GCM_SHA384`), all ICE traffic is additionally encapsulated inside CNSA 2.0
TLS 1.3, and `rtci-turn` enforces RFC 8489 `PASSWORD-ALGORITHM = SHA-256` +
`MESSAGE-INTEGRITY-SHA256` on both server and client.
