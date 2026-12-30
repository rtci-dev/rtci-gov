//! Tamper-evident NIST SP 800-53 (`AU-2` / `AU-3` / `AU-9`) SHA-384 hash-chained SIEM security
//! audit trail.
//!
//! Every recorded [`SecurityAuditEvent`] binds its canonical payload to the previous entry's
//! SHA-384 digest (`entry_hash = SHA-384(prev_hash || "\n" || canonical_payload_json)`), allowing
//! independent auditors or SIEM ingestion pipelines to detect deletion, reordering, or tampering
//! of security logs offline via [`AuditTrail::verify_ndjson_chain`].

use std::sync::Arc;

use rtci::crypto::{HashAlgorithm, RTCCrypto, RTCCryptoProvider};
use serde::{Deserialize, Serialize};

use crate::error::GovError;

/// Genesis chain digest (48 zero bytes hex-encoded, 96 hex chars) preceding sequence `1`.
pub const GENESIS_HASH_HEX: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Structured security event variants aligned with NIST SP 800-53 `AU-2` (Event Logging) and
/// `AU-3` (Content of Audit Records).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SecurityEventKind {
    /// FIPS 140-3 startup / periodic posture verification.
    FipsPostCheck {
        /// Active FIPS mode flag (`rtci::crypto::providers::is_fips_mode()`).
        fips_mode: bool,
        /// Active [`FederalProfile`](crate::profile::FederalProfile) name.
        profile: String,
    },
    /// DTLS 1.3 handshake completed cleanly.
    HandshakeCompleted {
        /// Peer identifier (subject DN, ICE address, or session ID).
        peer_id: String,
        /// Negotiated protocol version (e.g. `"DTLS 1.3"`).
        tls_version: String,
        /// Negotiated key exchange group (e.g. `"MLKEM1024"`, `"SecP384r1MLKEM1024"`).
        tls_group: String,
        /// Negotiated cipher suite (e.g. `"TLS_AES_256_GCM_SHA384"`).
        cipher_suite: String,
        /// SHA-384 hex fingerprint of the RFC 9266 `tls-exporter` channel binding (never the raw
        /// secret itself, safe for SIEM export).
        channel_binding_sha384: Option<String>,
    },
    /// DTLS / TLS handshake rejected or downgraded attempt blocked.
    HandshakeRejected {
        /// Peer identifier.
        peer_id: String,
        /// Machine-readable rejection reason.
        reason: String,
    },
    /// DoD PKI / federal CA certificate + CRL/OCSP verification succeeded.
    PkiVerificationSucceeded {
        /// Subject Distinguished Name.
        subject_dn: String,
        /// Issuer Distinguished Name.
        issuer_dn: String,
        /// Uppercase hex certificate serial number.
        serial_hex: String,
    },
    /// DoD PKI / federal CA verification failed (expired, untrusted, or revoked).
    PkiVerificationFailed {
        /// Subject Distinguished Name (if parseable).
        subject_dn: String,
        /// Failure detail.
        reason: String,
    },
    /// TURN server rejected a legacy/unauthorized authentication attempt (e.g. MD5 or SHA-1).
    TurnAuthRejected {
        /// Client IP/port string.
        client_addr: String,
        /// Rejection reason.
        reason: String,
    },
    /// CycloneDX 1.6 CBOM exported for continuous monitoring.
    CbomExported {
        /// Active federal profile.
        profile: String,
        /// SHA-384 hex digest of the emitted CBOM document.
        cbom_sha384: String,
    },
}

/// Canonical payload hashed into [`SecurityAuditEvent::entry_hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AuditPayload {
    sequence: u64,
    timestamp_unix: i64,
    service: String,
    success: bool,
    event: SecurityEventKind,
}

/// Single tamper-evident NIST SP 800-53 SIEM audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAuditEvent {
    /// Monotonic 1-based sequence number within this audit trail.
    pub sequence: u64,
    /// UTC Unix timestamp (seconds) supplied deterministically by the caller.
    pub timestamp_unix: i64,
    /// Logical service / enclave component name (`AU-3` source).
    pub service: String,
    /// Event outcome (`true` = succeeded/permitted, `false` = failed/denied).
    pub success: bool,
    /// Structured event details (`AU-2` / `AU-3`).
    pub event: SecurityEventKind,
    /// Previous record's SHA-384 hex digest (or [`GENESIS_HASH_HEX`] for sequence `1`).
    pub prev_hash: String,
    /// `SHA-384(prev_hash || "\n" || canonical_payload_json)` as lowercase hex.
    pub entry_hash: String,
}

impl SecurityAuditEvent {
    /// Serializes this record as a single NDJSON (JSON-Lines) line for SIEM ingestion.
    pub fn to_ndjson(&self) -> Result<String, GovError> {
        Ok(serde_json::to_string(self)?)
    }
}

/// Computes a safe SIEM-loggable SHA-384 hex digest of an RFC 9266 DTLS channel binding (so the
/// raw 32-byte channel binding secret never leaves the host while sessions remain correlatable).
pub fn channel_binding_audit_digest(
    channel_binding: &[u8; 32],
    crypto: &dyn RTCCrypto,
) -> Result<String, GovError> {
    let digest = crypto
        .hash(HashAlgorithm::Sha384, channel_binding)
        .map_err(|e| GovError::Crypto(e.to_string()))?;
    Ok(hex_encode(&digest))
}

/// Stateful, in-memory SHA-384 hash-chained NIST SP 800-53 audit trail producer.
pub struct AuditTrail {
    service: String,
    provider: Arc<dyn RTCCryptoProvider>,
    sequence: u64,
    last_hash: String,
    entries: Vec<SecurityAuditEvent>,
}

impl AuditTrail {
    /// Creates a new audit trail anchored at [`GENESIS_HASH_HEX`].
    #[must_use]
    pub fn new(service: impl Into<String>, provider: Arc<dyn RTCCryptoProvider>) -> Self {
        Self {
            service: service.into(),
            provider,
            sequence: 0,
            last_hash: GENESIS_HASH_HEX.to_owned(),
            entries: Vec::new(),
        }
    }

    /// Resumes an existing persisted SHA-384 audit trail across process restarts without resetting
    /// the chain to [`GENESIS_HASH_HEX`].
    ///
    /// Pass the `sequence` and `entry_hash` of the last flushed [`SecurityAuditEvent`]; the next
    /// call to [`record`](Self::record) emits `last_sequence + 1` chained to `last_hash`.
    pub fn resume_from_chain(
        service: impl Into<String>,
        provider: Arc<dyn RTCCryptoProvider>,
        last_sequence: u64,
        last_hash: impl Into<String>,
    ) -> Result<Self, GovError> {
        let last_hash = last_hash.into();
        if last_hash.len() != 96
            || !last_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(GovError::AuditChainBroken {
                sequence: last_sequence,
                detail: "last_hash must be a 96-character lowercase hex SHA-384 digest".to_owned(),
            });
        }
        Ok(Self {
            service: service.into(),
            provider,
            sequence: last_sequence,
            last_hash,
            entries: Vec::new(),
        })
    }

    /// Appends a new hash-chained event at caller-supplied `timestamp_unix` (deterministic; reads
    /// no ambient clock) and returns the sealed [`SecurityAuditEvent`].
    pub fn record(
        &mut self,
        timestamp_unix: i64,
        event: SecurityEventKind,
        success: bool,
    ) -> Result<SecurityAuditEvent, GovError> {
        let next_seq = self.sequence + 1;
        let payload = AuditPayload {
            sequence: next_seq,
            timestamp_unix,
            service: self.service.clone(),
            success,
            event: event.clone(),
        };
        let entry_hash = compute_entry_hash(&self.last_hash, &payload, self.provider.crypto())?;
        let sealed = SecurityAuditEvent {
            sequence: next_seq,
            timestamp_unix,
            service: self.service.clone(),
            success,
            event,
            prev_hash: self.last_hash.clone(),
            entry_hash: entry_hash.clone(),
        };
        self.sequence = next_seq;
        self.last_hash = entry_hash;
        self.entries.push(sealed.clone());
        Ok(sealed)
    }

    /// Returns all recorded entries in order.
    #[must_use]
    pub fn entries(&self) -> &[SecurityAuditEvent] {
        &self.entries
    }

    /// Returns the SHA-384 tip hash of the trail (or [`GENESIS_HASH_HEX`] if empty).
    #[must_use]
    pub fn head_hash(&self) -> &str {
        &self.last_hash
    }

    /// Exports the entire trail as newline-delimited JSON (NDJSON).
    pub fn export_ndjson(&self) -> Result<String, GovError> {
        let mut out = String::new();
        for entry in &self.entries {
            out.push_str(&entry.to_ndjson()?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Independently verifies an NDJSON audit trail exported from [`AuditTrail`], ensuring strict
    /// monotonic sequence numbers (`1..=N`), continuous `prev_hash` linkage from
    /// [`GENESIS_HASH_HEX`], and valid SHA-384 digests on every line.
    pub fn verify_ndjson_chain(ndjson: &str, crypto: &dyn RTCCrypto) -> Result<usize, GovError> {
        let mut expected_prev = GENESIS_HASH_HEX.to_owned();
        let mut count = 0usize;

        for (expected_seq, line) in (1_u64..).zip(ndjson.lines().filter(|l| !l.trim().is_empty())) {
            let record: SecurityAuditEvent = serde_json::from_str(line)?;
            if record.sequence != expected_seq {
                return Err(GovError::AuditChainBroken {
                    sequence: record.sequence,
                    detail: format!("expected sequence {expected_seq}, got {}", record.sequence),
                });
            }
            if record.prev_hash != expected_prev {
                return Err(GovError::AuditChainBroken {
                    sequence: record.sequence,
                    detail: "prev_hash does not match preceding entry_hash".to_owned(),
                });
            }
            let payload = AuditPayload {
                sequence: record.sequence,
                timestamp_unix: record.timestamp_unix,
                service: record.service,
                success: record.success,
                event: record.event,
            };
            let recomputed = compute_entry_hash(&record.prev_hash, &payload, crypto)?;
            if record.entry_hash != recomputed {
                return Err(GovError::AuditChainBroken {
                    sequence: record.sequence,
                    detail: "entry_hash SHA-384 mismatch (record tampered)".to_owned(),
                });
            }
            expected_prev = record.entry_hash;
            count += 1;
        }
        Ok(count)
    }
}

fn compute_entry_hash(
    prev_hash: &str,
    payload: &AuditPayload,
    crypto: &dyn RTCCrypto,
) -> Result<String, GovError> {
    let canonical = serde_json::to_string(payload)?;
    let mut input = Vec::with_capacity(prev_hash.len() + 1 + canonical.len());
    input.extend_from_slice(prev_hash.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(canonical.as_bytes());
    let digest = crypto
        .hash(HashAlgorithm::Sha384, &input)
        .map_err(|e| GovError::Crypto(e.to_string()))?;
    Ok(hex_encode(&digest))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
