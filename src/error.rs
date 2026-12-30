//! Typed error types for `rtci-gov` federal compliance enforcement.

use thiserror::Error;

/// Errors returned by `rtci-gov` profile enforcement, DoD PKI verification, SIEM audit logging,
/// and CBOM generation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GovError {
    /// FIPS 140-3 mode was required by the selected [`FederalProfile`](crate::profile::FederalProfile)
    /// but the binary is not running an active FIPS 140-3 module (`crypto-aws-lc-fips`).
    #[error(
        "FIPS 140-3 mode is required by profile `{profile}`, but the active build is not in FIPS \
         mode (compile with `--features crypto-aws-lc-fips`)"
    )]
    FipsModeRequired {
        /// Name of the active federal profile.
        profile: &'static str,
    },

    /// The supplied crypto provider lacks a primitive required by the active federal profile.
    #[error(
        "crypto provider `{provider}` lacks required algorithm `{algorithm}` for profile `{profile}`"
    )]
    UnsupportedAlgorithm {
        /// Active federal profile name.
        profile: &'static str,
        /// Provider name.
        provider: &'static str,
        /// Missing algorithm description.
        algorithm: &'static str,
    },

    /// Failed to decode a PEM block for a certificate or CRL.
    #[error("failed to parse PEM input: {0}")]
    InvalidPem(String),

    /// Failed to parse a DER-encoded X.509 certificate or CRL.
    #[error("failed to parse X.509 structure: {0}")]
    InvalidX509(String),

    /// A certificate failed validity-window verification (`notBefore` / `notAfter`).
    #[error(
        "certificate `{subject}` is not valid at unix timestamp {now_unix} (valid {not_before}..={not_after})"
    )]
    CertificateExpiredOrNotYetValid {
        /// Subject distinguished name.
        subject: String,
        /// Verification timestamp (Unix seconds).
        now_unix: i64,
        /// Certificate `notBefore` (Unix seconds).
        not_before: i64,
        /// Certificate `notAfter` (Unix seconds).
        not_after: i64,
    },

    /// The leaf certificate does not chain to any configured trusted CA anchor.
    #[error("certificate `{subject}` (issuer `{issuer}`) is not signed by a trusted CA anchor")]
    UntrustedIssuer {
        /// Leaf subject DN.
        subject: String,
        /// Leaf issuer DN.
        issuer: String,
    },

    /// The certificate serial number appears on a loaded CRL or was reported revoked by OCSP.
    #[error("certificate serial `{serial_hex}` (subject `{subject}`) is revoked: {reason}")]
    CertificateRevoked {
        /// Subject DN.
        subject: String,
        /// Uppercase hex serial number.
        serial_hex: String,
        /// Revocation source / reason.
        reason: String,
    },

    /// A loaded CRL is expired (`nextUpdate < now`) or missing while strict freshness is enabled.
    #[error("revocation data for issuer `{issuer}` is missing or stale: {detail}")]
    StaleOrMissingRevocationData {
        /// Issuer DN.
        issuer: String,
        /// Diagnostic detail.
        detail: String,
    },

    /// The certificate's signature algorithm or key strength violates the active policy.
    #[error("certificate `{subject}` violates cryptographic policy: {detail}")]
    WeakCertificatePolicy {
        /// Subject DN.
        subject: String,
        /// Policy violation detail.
        detail: String,
    },

    /// An X.509 RFC 5280 structural constraint (`BasicConstraints`, `KeyUsage`, `ExtendedKeyUsage`,
    /// or `pathLenConstraint`) was violated.
    #[error("certificate `{subject}` failed X.509 constraint check: {detail}")]
    InvalidCertificateConstraint {
        /// Subject DN.
        subject: String,
        /// Violated constraint detail.
        detail: String,
    },

    /// Cryptographic hash or verification error from `rtci-crypto`.
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    /// Serialization error for SIEM JSON or CycloneDX CBOM output.
    #[error("JSON serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Integrity verification failed on a hash-chained NIST SP 800-53 audit trail.
    #[error("audit trail hash chain broken at sequence {sequence}: {detail}")]
    AuditChainBroken {
        /// Sequence number where verification failed.
        sequence: u64,
        /// Mismatch description.
        detail: String,
    },
}
