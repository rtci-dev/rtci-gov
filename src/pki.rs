//! DoD PKI / Federal Enterprise X.509 trust-anchor, CRL revocation, and pluggable OCSP
//! verification for DTLS and `turns:` mTLS peer certificates.
//!
//! Designed for air-gapped / SCIF and connected federal enclaves:
//! - Parses PEM or DER trust anchor CA certificates (e.g. DoD Root CA 3/4/5/6 & intermediate CAs).
//! - Parses PEM or DER X.509 Certificate Revocation Lists (CRLs) and checks serial revocation per
//!   issuer with strict `nextUpdate` freshness enforcement (fail-closed when `require_crl` is set).
//! - Supports a pluggable [`OcspStatusChecker`] callback for online/stapled OCSP enforcement
//!   (fail-closed on `Revoked` or `Unknown`).
//! - Cryptographically verifies the leaf certificate's signature against its issuing trust anchor
//!   using `rtci-crypto` (supporting `ML-DSA-87`, `ECDSA-P384-SHA384`, `ECDSA-P256-SHA256`, and
//!   `RSA-2048+` SHA-256/384/512) with zero ambient clock reads (`now_unix` injected explicitly).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rtci::crypto::{PublicKey, PublicKeyEncoding, RTCCrypto, SignatureScheme};
use serde::{Deserialize, Serialize};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;
use x509_parser::revocation_list::CertificateRevocationList;

use crate::error::GovError;

/// OCSP revocation verdict returned by a pluggable [`OcspStatusChecker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcspVerdict {
    /// Responder confirmed the certificate is not revoked.
    Good,
    /// Responder reported the certificate is revoked.
    Revoked {
        /// Human-readable revocation reason.
        reason: String,
    },
    /// Responder returned `unknown` or could not be reached.
    Unknown {
        /// Diagnostic detail.
        detail: String,
    },
}

/// Pluggable OCSP status verifier (stapled or live responder) invoked by [`DodPkiVerifier`].
pub trait OcspStatusChecker: Send + Sync {
    /// Checks OCSP status for `leaf_der` issued by `issuer_der` at `now_unix`.
    fn check(&self, leaf_der: &[u8], issuer_der: &[u8], now_unix: i64) -> OcspVerdict;
}

/// Verified X.509 peer identity extracted by [`DodPkiVerifier::verify_leaf_der`], suitable for
/// authorization decisions and NIST SP 800-53 SIEM audit logging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPeerIdentity {
    /// Subject Distinguished Name (`CN=...`).
    pub subject_dn: String,
    /// First Common Name (`CN`) if present.
    pub common_name: Option<String>,
    /// Issuer Distinguished Name.
    pub issuer_dn: String,
    /// Uppercase hexadecimal certificate serial number.
    pub serial_hex: String,
    /// Signature algorithm OID (e.g. `2.16.840.1.101.3.4.3.19` for ML-DSA-87).
    pub signature_algorithm_oid: String,
    /// Subject Alternative Name DNS entries.
    pub san_dns: Vec<String>,
    /// Subject Alternative Name URI entries (e.g. SPIFFE or DoD UPN URIs).
    pub san_uris: Vec<String>,
    /// Certificate `notAfter` Unix timestamp (seconds).
    pub not_after_unix: i64,
}

#[derive(Clone)]
struct TrustAnchor {
    der: Vec<u8>,
    subject_raw: Vec<u8>,
    subject_dn: String,
    spki_raw: Vec<u8>,
    spki_alg_oid: String,
    spki_key_bytes: Vec<u8>,
}

#[derive(Clone)]
struct LoadedCrl {
    issuer_dn: String,
    next_update_unix: Option<i64>,
    revoked_serials: HashSet<Vec<u8>>,
}

/// Fail-closed DoD PKI / federal X.509 verifier with CA signature verification, CRL revocation
/// checking, optional strict CNSA 2.0 signature algorithm restriction, and pluggable OCSP hooks.
pub struct DodPkiVerifier {
    anchors: Vec<TrustAnchor>,
    crls_by_issuer: HashMap<Vec<u8>, LoadedCrl>,
    require_crl: bool,
    enforce_crl_freshness: bool,
    require_cnsa_2_0_algorithms: bool,
    ocsp_checker: Option<Arc<dyn OcspStatusChecker>>,
}

impl Default for DodPkiVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DodPkiVerifier {
    /// Creates a new empty verifier with strict CRL freshness enabled by default.
    #[must_use]
    pub fn new() -> Self {
        Self {
            anchors: Vec::new(),
            crls_by_issuer: HashMap::new(),
            require_crl: false,
            enforce_crl_freshness: true,
            require_cnsa_2_0_algorithms: false,
            ocsp_checker: None,
        }
    }

    /// Requires a loaded CRL for the issuing CA (fail-closed if no CRL was loaded for the issuer).
    #[must_use]
    pub fn with_require_crl(mut self, require: bool) -> Self {
        self.require_crl = require;
        self
    }

    /// Enforces `now_unix <= crl.next_update` on loaded CRLs (enabled by default).
    #[must_use]
    pub fn with_enforce_crl_freshness(mut self, enforce: bool) -> Self {
        self.enforce_crl_freshness = enforce;
        self
    }

    /// Restricts accepted leaf certificate signature algorithms to CNSA 2.0 approved algorithms
    /// (`ML-DSA-87` `2.16.840.1.101.3.4.3.19` and `ECDSA-P384-SHA384` `1.2.840.10045.4.3.3`).
    #[must_use]
    pub fn with_require_cnsa_2_0_algorithms(mut self, require: bool) -> Self {
        self.require_cnsa_2_0_algorithms = require;
        self
    }

    /// Attaches a pluggable [`OcspStatusChecker`] invoked after CA and CRL verification.
    #[must_use]
    pub fn with_ocsp_checker(mut self, checker: Arc<dyn OcspStatusChecker>) -> Self {
        self.ocsp_checker = Some(checker);
        self
    }

    /// Loads one or more PEM-encoded CA trust anchors (`-----BEGIN CERTIFICATE-----`).
    pub fn add_trust_anchors_pem(&mut self, pem_bytes: &[u8]) -> Result<usize, GovError> {
        let mut added = 0usize;
        for item in x509_parser::pem::Pem::iter_from_buffer(pem_bytes) {
            let pem = item.map_err(|e| GovError::InvalidPem(e.to_string()))?;
            if pem.label == "CERTIFICATE" {
                self.add_trust_anchor_der(&pem.contents)?;
                added += 1;
            }
        }
        if added == 0 {
            return Err(GovError::InvalidPem(
                "no CERTIFICATE PEM blocks found in trust anchor bundle".to_owned(),
            ));
        }
        Ok(added)
    }

    /// Loads a single DER-encoded CA trust anchor certificate.
    pub fn add_trust_anchor_der(&mut self, der: &[u8]) -> Result<(), GovError> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| GovError::InvalidX509(format!("CA cert: {e}")))?;
        self.anchors.push(TrustAnchor {
            der: der.to_vec(),
            subject_raw: cert.subject().as_raw().to_vec(),
            subject_dn: cert.subject().to_string(),
            spki_raw: cert.public_key().raw.to_vec(),
            spki_alg_oid: cert.public_key().algorithm.algorithm.to_id_string(),
            spki_key_bytes: cert.public_key().subject_public_key.data.to_vec(),
        });
        Ok(())
    }

    /// Loads a PEM-encoded X.509 CRL (`-----BEGIN X509 CRL-----`), verifying its signature against
    /// a loaded trust anchor using `crypto`.
    pub fn add_crl_pem(
        &mut self,
        pem_bytes: &[u8],
        crypto: &dyn RTCCrypto,
    ) -> Result<usize, GovError> {
        let mut added = 0usize;
        for item in x509_parser::pem::Pem::iter_from_buffer(pem_bytes) {
            let pem = item.map_err(|e| GovError::InvalidPem(e.to_string()))?;
            if pem.label == "X509 CRL" {
                self.add_crl_der(&pem.contents, crypto)?;
                added += 1;
            }
        }
        if added == 0 {
            return Err(GovError::InvalidPem(
                "no X509 CRL PEM blocks found".to_owned(),
            ));
        }
        Ok(added)
    }

    /// Loads a DER-encoded X.509 CRL, cryptographically verifying its signature against a matching
    /// loaded trust anchor before indexing its revoked serial numbers.
    pub fn add_crl_der(&mut self, der: &[u8], crypto: &dyn RTCCrypto) -> Result<(), GovError> {
        let (_, crl) = CertificateRevocationList::from_der(der)
            .map_err(|e| GovError::InvalidX509(format!("CRL: {e}")))?;
        let issuer_raw = crl.issuer().as_raw().to_vec();
        let issuer_dn = crl.issuer().to_string();

        let anchor = self
            .anchors
            .iter()
            .find(|a| a.subject_raw == issuer_raw)
            .ok_or_else(|| GovError::UntrustedIssuer {
                subject: format!("CRL({issuer_dn})"),
                issuer: issuer_dn.clone(),
            })?;

        verify_x509_signature(
            anchor,
            &crl.signature_algorithm.algorithm.to_id_string(),
            crl.tbs_cert_list.as_ref(),
            crl.signature_value.data.as_ref(),
            crypto,
        )?;

        let mut revoked_serials = HashSet::new();
        for entry in crl.iter_revoked_certificates() {
            revoked_serials.insert(normalize_serial(entry.raw_serial()));
        }

        let next_update_unix = crl.next_update().map(|t| t.timestamp());
        self.crls_by_issuer.insert(
            issuer_raw,
            LoadedCrl {
                issuer_dn,
                next_update_unix,
                revoked_serials,
            },
        );
        Ok(())
    }

    /// Verifies a DER-encoded peer leaf certificate against the configured trust anchors, validity
    /// window (`now_unix`), CNSA 2.0 algorithm policy (if enabled), CRLs, and OCSP checker.
    pub fn verify_leaf_der(
        &self,
        leaf_der: &[u8],
        now_unix: i64,
        crypto: &dyn RTCCrypto,
    ) -> Result<VerifiedPeerIdentity, GovError> {
        let (_, cert) = X509Certificate::from_der(leaf_der)
            .map_err(|e| GovError::InvalidX509(format!("leaf cert: {e}")))?;

        let subject_dn = cert.subject().to_string();
        let issuer_dn = cert.issuer().to_string();
        let serial_norm = normalize_serial(cert.raw_serial());
        let serial_hex = hex_upper(&serial_norm);
        let sig_oid = cert.signature_algorithm.algorithm.to_id_string();

        // 1. Validity window check (deterministic caller-injected clock).
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_unix < not_before || now_unix > not_after {
            return Err(GovError::CertificateExpiredOrNotYetValid {
                subject: subject_dn,
                now_unix,
                not_before,
                not_after,
            });
        }

        // 2. Optional CNSA 2.0 algorithm restriction.
        if self.require_cnsa_2_0_algorithms && !is_cnsa_2_0_sig_oid(&sig_oid) {
            return Err(GovError::WeakCertificatePolicy {
                subject: subject_dn,
                detail: format!(
                    "signature algorithm OID {sig_oid} is not permitted under CNSA 2.0 (expected ML-DSA-87 or ECDSA-P384-SHA384)"
                ),
            });
        }

        // 3. Find matching trust anchor and cryptographically verify leaf signature.
        let issuer_raw = cert.issuer().as_raw();
        let mut matched_anchor: Option<&TrustAnchor> = None;
        for anchor in self.anchors.iter().filter(|a| a.subject_raw == issuer_raw) {
            if verify_x509_signature(
                anchor,
                &sig_oid,
                cert.tbs_certificate.as_ref(),
                cert.signature_value.data.as_ref(),
                crypto,
            )
            .is_ok()
            {
                matched_anchor = Some(anchor);
                break;
            }
        }
        let anchor = matched_anchor.ok_or_else(|| GovError::UntrustedIssuer {
            subject: subject_dn.clone(),
            issuer: issuer_dn.clone(),
        })?;

        // 4. CRL revocation & freshness enforcement.
        match self.crls_by_issuer.get(issuer_raw) {
            Some(crl) => {
                if self.enforce_crl_freshness
                    && let Some(next_upd) = crl.next_update_unix
                    && now_unix > next_upd
                {
                    return Err(GovError::StaleOrMissingRevocationData {
                        issuer: crl.issuer_dn.clone(),
                        detail: format!("CRL nextUpdate {next_upd} expired at {now_unix}"),
                    });
                }
                if crl.revoked_serials.contains(&serial_norm) {
                    return Err(GovError::CertificateRevoked {
                        subject: subject_dn,
                        serial_hex,
                        reason: format!("listed on CRL issued by {}", crl.issuer_dn),
                    });
                }
            }
            None if self.require_crl => {
                return Err(GovError::StaleOrMissingRevocationData {
                    issuer: issuer_dn,
                    detail: "no CRL loaded for issuing CA while require_crl=true".to_owned(),
                });
            }
            None => {}
        }

        // 5. Optional OCSP revocation verification (fail-closed on Revoked or Unknown).
        if let Some(ocsp) = &self.ocsp_checker {
            match ocsp.check(leaf_der, &anchor.der, now_unix) {
                OcspVerdict::Good => {}
                OcspVerdict::Revoked { reason } => {
                    return Err(GovError::CertificateRevoked {
                        subject: subject_dn,
                        serial_hex,
                        reason: format!("OCSP revoked: {reason}"),
                    });
                }
                OcspVerdict::Unknown { detail } => {
                    return Err(GovError::StaleOrMissingRevocationData {
                        issuer: issuer_dn,
                        detail: format!("OCSP unknown/unavailable: {detail}"),
                    });
                }
            }
        }

        let common_name = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned);

        let mut san_dns = Vec::new();
        let mut san_uris = Vec::new();
        for ext in cert.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(d) => san_dns.push((*d).to_owned()),
                        GeneralName::URI(u) => san_uris.push((*u).to_owned()),
                        _ => {}
                    }
                }
            }
        }

        Ok(VerifiedPeerIdentity {
            subject_dn,
            common_name,
            issuer_dn,
            serial_hex,
            signature_algorithm_oid: sig_oid,
            san_dns,
            san_uris,
            not_after_unix: not_after,
        })
    }
}

fn is_cnsa_2_0_sig_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.16.840.1.101.3.4.3.19" // id-ml-dsa-87 (FIPS 204 / RFC 9881)
            | "1.2.840.10045.4.3.3" // ecdsa-with-SHA384 (NIST P-384 transitional)
    )
}

fn verify_x509_signature(
    anchor: &TrustAnchor,
    sig_oid: &str,
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    crypto: &dyn RTCCrypto,
) -> Result<(), GovError> {
    let (scheme, key_bytes, encoding) = match sig_oid {
        // FIPS 204 ML-DSA-87 (RFC 9881)
        "2.16.840.1.101.3.4.3.19" => (
            SignatureScheme::MlDsa87,
            anchor.spki_key_bytes.as_slice(),
            PublicKeyEncoding::MlDsa87Raw,
        ),
        // ECDSA with SHA-384 (P-384)
        "1.2.840.10045.4.3.3" => (
            SignatureScheme::EcdsaP384Sha384,
            anchor.spki_key_bytes.as_slice(),
            PublicKeyEncoding::EcUncompressedPoint,
        ),
        // ECDSA with SHA-256 (P-256)
        "1.2.840.10045.4.3.2" => (
            SignatureScheme::EcdsaP256Sha256,
            anchor.spki_key_bytes.as_slice(),
            PublicKeyEncoding::EcUncompressedPoint,
        ),
        // RSA PKCS#1 v1.5 with SHA-256 / SHA-384 / SHA-512
        "1.2.840.113549.1.1.11" => (
            SignatureScheme::RsaPkcs1Sha256,
            anchor.spki_key_bytes.as_slice(),
            PublicKeyEncoding::RsaPkcs1Der,
        ),
        "1.2.840.113549.1.1.12" => (
            SignatureScheme::RsaPkcs1Sha384,
            anchor.spki_key_bytes.as_slice(),
            PublicKeyEncoding::RsaPkcs1Der,
        ),
        "1.2.840.113549.1.1.13" => (
            SignatureScheme::RsaPkcs1Sha512,
            anchor.spki_key_bytes.as_slice(),
            PublicKeyEncoding::RsaPkcs1Der,
        ),
        other => {
            let _ = (&anchor.spki_raw, &anchor.spki_alg_oid);
            return Err(GovError::WeakCertificatePolicy {
                subject: anchor.subject_dn.clone(),
                detail: format!("unsupported X.509 signature algorithm OID {other}"),
            });
        }
    };

    crypto
        .verify_signature(
            scheme,
            PublicKey {
                encoding,
                bytes: key_bytes,
            },
            tbs_bytes,
            sig_bytes,
        )
        .map_err(|e| GovError::Crypto(format!("X.509 signature verification failed: {e}")))
}

fn normalize_serial(raw: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = raw.iter().copied().skip_while(|&b| b == 0).collect();
    if trimmed.is_empty() { vec![0] } else { trimmed }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}
