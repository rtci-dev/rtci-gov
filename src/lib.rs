//! # `rtci-gov` — Federal, Defense & Regulated Compliance Pack for `rtci`
//!
//! Turnkey NSA CNSA 2.0, FIPS 140-3, DoD PKI X.509 CRL/OCSP verification, tamper-evident
//! NIST SP 800-53 (`AU-2` / `AU-3` / `AU-9`) SHA-384 hash-chained SIEM audit logging, and
//! runtime CycloneDX 1.6 CBOM generation built cleanly on top of the permissive
//! (`MIT OR Apache-2.0`) `rtci` stack.
//!
//! ## Licensing
//!
//! Dual-licensed under `AGPL-3.0-only` (open source) or the Brainwires Commercial Federal License
//! (`COMMERCIAL_LICENSE.md`, $10,000/company/year — unlimited seats and deployed binaries, zero
//! AGPL copyleft obligations).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod cbom;
pub mod error;
pub mod pki;
pub mod profile;

pub use audit::{
    AuditTrail, GENESIS_HASH_HEX, SecurityAuditEvent, SecurityEventKind,
    channel_binding_audit_digest,
};
pub use cbom::{build_runtime_cbom_value, export_runtime_cbom};
pub use error::GovError;
pub use pki::{DodPkiVerifier, OcspStatusChecker, OcspVerdict, RequiredEku, VerifiedPeerIdentity};
pub use profile::{FederalProfile, RuntimePosture};
