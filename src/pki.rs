//! DoD PKI / Federal Enterprise X.509 multi-tier chain, RFC 5280 constraint, CRL revocation,
//! and pluggable OCSP verification for DTLS and `turns:` mTLS peer certificates.
//!
//! Designed for air-gapped / SCIF and connected federal enclaves:
//! - Parses PEM or DER trust anchor CA certificates (e.g. DoD Root CA 3/4/5/6) and supports
//!   multi-tier intermediate CA chains (`Root CA -> Intermediate CA(s) -> Leaf`, up to 6
//!   intermediates) via [`DodPkiVerifier::verify_chain_der`].
//! - Enforces RFC 5280 structural constraints: `BasicConstraints` (`cA=false` on leaf, `cA=true`
//!   and `pathLenConstraint` on intermediates), `KeyUsage` (`digitalSignature` on leaf when
//!   present, `keyCertSign` on intermediates, `cRLSign` on CRL issuers), and configurable
//!   [`RequiredEku`] (`serverAuth` / `clientAuth`).
//! - Under [`with_require_cnsa_2_0_algorithms(true)`](DodPkiVerifier::with_require_cnsa_2_0_algorithms),
//!   validates **both** the issuer signature algorithm **and** each certificate's own
//!   `SubjectPublicKeyInfo` (`ML-DSA-87` or `NIST P-384`), preventing weak P-256/RSA/Ed25519 leaf
//!   keys even when signed by a strong CA.
//! - Parses PEM or DER X.509 CRLs signed by any loaded trust anchor or intermediate CA and checks
//!   revocation + strict `nextUpdate` freshness at every hop in the chain.
//! - Supports a pluggable [`OcspStatusChecker`] callback (fail-closed on `Revoked` or `Unknown`)
//!   and a 1-call [`DodPkiVerifier::into_dtls_verify_callback`] adapter for `rtci-dtls`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rtci::crypto::{PublicKey, PublicKeyEncoding, RTCCrypto, RTCCryptoProvider, SignatureScheme};
use rtci::dtls::config::VerifyPeerCertificateFn;
use serde::{Deserialize, Serialize};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;
use x509_parser::revocation_list::CertificateRevocationList;

use crate::error::GovError;

/// Maximum number of intermediate CA certificates permitted between leaf and trust anchor.
const MAX_INTERMEDIATE_DEPTH: usize = 6;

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

/// Extended Key Usage requirement enforced on verified leaf certificates (RFC 5280 §4.2.1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequiredEku {
    /// Do not require a specific Extended Key Usage OID.
    #[default]
    Any,
    /// Require `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`) or `anyExtendedKeyUsage`.
    ServerAuth,
    /// Require `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`) or `anyExtendedKeyUsage`.
    ClientAuth,
    /// Require either `id-kp-serverAuth` or `id-kp-clientAuth` (or `anyExtendedKeyUsage`).
    ServerOrClientAuth,
}

/// Pluggable OCSP status verifier (stapled or live responder) invoked by [`DodPkiVerifier`].
pub trait OcspStatusChecker: Send + Sync {
    /// Checks OCSP status for `cert_der` issued by `issuer_der` at `now_unix`.
    fn check(&self, cert_der: &[u8], issuer_der: &[u8], now_unix: i64) -> OcspVerdict;
}

/// Verified X.509 peer identity extracted by [`DodPkiVerifier::verify_chain_der`] /
/// [`DodPkiVerifier::verify_leaf_der`], suitable for authorization decisions and NIST SP 800-53
/// SIEM audit logging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPeerIdentity {
    /// Subject Distinguished Name (`CN=...`).
    pub subject_dn: String,
    /// First Common Name (`CN`) if present.
    pub common_name: Option<String>,
    /// Immediate Issuer Distinguished Name.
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
    /// Number of verified intermediate CAs traversed between the leaf and the root trust anchor.
    pub chain_depth: usize,
}

#[derive(Clone)]
struct CaKeyMaterial {
    der: Vec<u8>,
    subject_raw: Vec<u8>,
    subject_dn: String,
    spki_raw: Vec<u8>,
    spki_alg_oid: String,
    spki_key_bytes: Vec<u8>,
    allows_crl_sign: bool,
}

impl CaKeyMaterial {
    fn from_cert(der: &[u8], cert: &X509Certificate<'_>) -> Self {
        let allows_crl_sign = cert
            .key_usage()
            .ok()
            .flatten()
            .is_none_or(|ku| ku.value.crl_sign());
        Self {
            der: der.to_vec(),
            subject_raw: cert.subject().as_raw().to_vec(),
            subject_dn: cert.subject().to_string(),
            spki_raw: cert.public_key().raw.to_vec(),
            spki_alg_oid: cert.public_key().algorithm.algorithm.to_id_string(),
            spki_key_bytes: cert.public_key().subject_public_key.data.to_vec(),
            allows_crl_sign,
        }
    }
}

#[derive(Clone)]
struct LoadedCrl {
    issuer_dn: String,
    next_update_unix: Option<i64>,
    revoked_serials: HashSet<Vec<u8>>,
}

/// Fail-closed DoD PKI / federal X.509 verifier with multi-tier intermediate CA chain walking,
/// RFC 5280 extension checks, CNSA 2.0 signature + SPKI enforcement, signed CRL verification,
/// and pluggable OCSP hooks.
pub struct DodPkiVerifier {
    anchors: Vec<CaKeyMaterial>,
    known_intermediates: Vec<CaKeyMaterial>,
    crls_by_issuer: HashMap<Vec<u8>, LoadedCrl>,
    require_crl: bool,
    enforce_crl_freshness: bool,
    require_cnsa_2_0_algorithms: bool,
    required_eku: RequiredEku,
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
            known_intermediates: Vec::new(),
            crls_by_issuer: HashMap::new(),
            require_crl: false,
            enforce_crl_freshness: true,
            require_cnsa_2_0_algorithms: false,
            required_eku: RequiredEku::Any,
            ocsp_checker: None,
        }
    }

    /// Requires a loaded CRL for every issuing CA in the chain (fail-closed if no CRL was loaded
    /// for an issuer).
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

    /// Restricts accepted leaf and intermediate certificate signature algorithms **and** subject
    /// public keys to CNSA 2.0 approved algorithms (`ML-DSA-87` and transitional `NIST P-384`).
    #[must_use]
    pub fn with_require_cnsa_2_0_algorithms(mut self, require: bool) -> Self {
        self.require_cnsa_2_0_algorithms = require;
        self
    }

    /// Enforces an RFC 5280 Extended Key Usage policy on verified leaf certificates.
    #[must_use]
    pub fn with_required_eku(mut self, eku: RequiredEku) -> Self {
        self.required_eku = eku;
        self
    }

    /// Attaches a pluggable [`OcspStatusChecker`] invoked at every hop in the verified chain.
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

    /// Loads a single DER-encoded CA trust anchor certificate (e.g. DoD Root CA 3/4/5/6).
    pub fn add_trust_anchor_der(&mut self, der: &[u8]) -> Result<(), GovError> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| GovError::InvalidX509(format!("CA cert: {e}")))?;
        self.anchors.push(CaKeyMaterial::from_cert(der, &cert));
        Ok(())
    }

    /// Registers an untrusted intermediate CA certificate (e.g. `DoD ID CA-62`) so CRLs signed by
    /// that intermediate CA can be cryptographically verified via [`add_crl_der`](Self::add_crl_der)
    /// / [`add_crl_pem`](Self::add_crl_pem) and used as a fallback intermediate pool during chain
    /// construction.
    ///
    /// Note: registered intermediates are **not** trust anchors — during verification they must
    /// still chain up to a loaded trust anchor in `anchors`.
    pub fn add_intermediate_ca_der(&mut self, der: &[u8]) -> Result<(), GovError> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| GovError::InvalidX509(format!("intermediate CA cert: {e}")))?;
        check_intermediate_constraints(&cert, 0)?;
        self.known_intermediates
            .push(CaKeyMaterial::from_cert(der, &cert));
        Ok(())
    }

    /// Registers one or more PEM-encoded intermediate CA certificates.
    pub fn add_intermediate_cas_pem(&mut self, pem_bytes: &[u8]) -> Result<usize, GovError> {
        let mut added = 0usize;
        for item in x509_parser::pem::Pem::iter_from_buffer(pem_bytes) {
            let pem = item.map_err(|e| GovError::InvalidPem(e.to_string()))?;
            if pem.label == "CERTIFICATE" {
                self.add_intermediate_ca_der(&pem.contents)?;
                added += 1;
            }
        }
        if added == 0 {
            return Err(GovError::InvalidPem(
                "no CERTIFICATE PEM blocks found in intermediate CA bundle".to_owned(),
            ));
        }
        Ok(added)
    }

    /// Loads a PEM-encoded X.509 CRL (`-----BEGIN X509 CRL-----`), verifying its signature against
    /// a loaded trust anchor or registered intermediate CA using `crypto`.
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
    /// loaded trust anchor or registered intermediate CA (enforcing `cRLSign` when `KeyUsage` is
    /// present) before indexing its revoked serial numbers.
    pub fn add_crl_der(&mut self, der: &[u8], crypto: &dyn RTCCrypto) -> Result<(), GovError> {
        let (_, crl) = CertificateRevocationList::from_der(der)
            .map_err(|e| GovError::InvalidX509(format!("CRL: {e}")))?;
        let issuer_raw = crl.issuer().as_raw().to_vec();
        let issuer_dn = crl.issuer().to_string();
        let crl_sig_oid = crl.signature_algorithm.algorithm.to_id_string();

        let issuer = self
            .anchors
            .iter()
            .chain(self.known_intermediates.iter())
            .filter(|ca| ca.subject_raw == issuer_raw)
            .find(|ca| {
                ca.allows_crl_sign
                    && verify_x509_signature(
                        ca,
                        &crl_sig_oid,
                        crl.tbs_cert_list.as_ref(),
                        crl.signature_value.data.as_ref(),
                        crypto,
                    )
                    .is_ok()
            })
            .ok_or_else(|| GovError::UntrustedIssuer {
                subject: format!("CRL({issuer_dn})"),
                issuer: issuer_dn.clone(),
            })?;
        let _ = issuer;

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

    /// Verifies a single DER-encoded peer leaf certificate (convenience wrapper over
    /// [`verify_chain_der`](Self::verify_chain_der) for 1-hop chains or chains whose intermediates
    /// were pre-registered via [`add_intermediate_ca_der`](Self::add_intermediate_ca_der)).
    pub fn verify_leaf_der(
        &self,
        leaf_der: &[u8],
        now_unix: i64,
        crypto: &dyn RTCCrypto,
    ) -> Result<VerifiedPeerIdentity, GovError> {
        self.verify_chain_der(&[leaf_der], now_unix, crypto)
    }

    /// Verifies a DER-encoded X.509 peer certificate chain (`chain_der[0]` = leaf certificate,
    /// `chain_der[1..]` = optional intermediate CA certificates presented by the peer) against the
    /// configured trust anchors, validity windows (`now_unix`), RFC 5280 constraints
    /// (`BasicConstraints`, `pathLenConstraint`, `KeyUsage`, `ExtendedKeyUsage`), CNSA 2.0
    /// signature + SPKI policy (if enabled), signed CRLs, and OCSP checker at every hop.
    pub fn verify_chain_der(
        &self,
        chain_der: &[&[u8]],
        now_unix: i64,
        crypto: &dyn RTCCrypto,
    ) -> Result<VerifiedPeerIdentity, GovError> {
        let Some(&leaf_der) = chain_der.first() else {
            return Err(GovError::InvalidX509(
                "peer presented an empty certificate chain".to_owned(),
            ));
        };

        let (_, leaf) = X509Certificate::from_der(leaf_der)
            .map_err(|e| GovError::InvalidX509(format!("leaf cert: {e}")))?;

        let subject_dn = leaf.subject().to_string();
        let issuer_dn = leaf.issuer().to_string();
        let serial_norm = normalize_serial(leaf.raw_serial());
        let serial_hex = hex_upper(&serial_norm);
        let sig_oid = leaf.signature_algorithm.algorithm.to_id_string();
        let not_after = leaf.validity().not_after.timestamp();

        // 1. Leaf validity, RFC 5280 constraints, EKU, and optional CNSA 2.0 algorithm/SPKI check.
        check_validity(&leaf, now_unix)?;
        check_leaf_constraints(&leaf, self.required_eku)?;
        if self.require_cnsa_2_0_algorithms {
            check_cnsa_2_0_cert_policy(&leaf)?;
        }

        // 2. Build pool of candidate intermediate DERs (peer-presented + pre-registered).
        let mut intermediate_pool: Vec<&[u8]> = chain_der[1..].to_vec();
        for known in &self.known_intermediates {
            intermediate_pool.push(&known.der);
        }

        // 3. Walk leaf -> intermediate(s) -> trust anchor, enforcing signatures, RFC 5280
        //    BasicConstraints/pathLenConstraint/KeyUsage, validity, CNSA 2.0 SPKI, CRL, and OCSP
        //    on EVERY hop.
        let mut visited_subjects: HashSet<Vec<u8>> = HashSet::new();
        visited_subjects.insert(leaf.subject().as_raw().to_vec());

        let chain_depth = self.verify_chain_recursive(
            leaf_der,
            &leaf,
            &intermediate_pool,
            now_unix,
            crypto,
            0,
            &mut visited_subjects,
        )?;

        let common_name = leaf
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned);

        let mut san_dns = Vec::new();
        let mut san_uris = Vec::new();
        for ext in leaf.extensions() {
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
            chain_depth,
        })
    }

    /// Wraps this verifier into a 1-call `rtci-dtls` [`VerifyPeerCertificateFn`] callback ready
    /// for `rtci::dtls::config::ConfigBuilder::with_verify_peer_certificate`.
    #[must_use]
    pub fn into_dtls_verify_callback(
        self: Arc<Self>,
        provider: Arc<dyn RTCCryptoProvider>,
        now_unix_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> VerifyPeerCertificateFn {
        Arc::new(move |raw_certs: &[Vec<u8>], _verified_chains| {
            let slices: Vec<&[u8]> = raw_certs.iter().map(Vec::as_slice).collect();
            let now_unix = now_unix_fn();
            self.verify_chain_der(&slices, now_unix, provider.crypto())
                .map(|_| ())
                .map_err(|err| rtci::dtls::error::Error::PeerCertificateRejected(err.to_string()))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_chain_recursive(
        &self,
        cert_der: &[u8],
        cert: &X509Certificate<'_>,
        intermediates: &[&[u8]],
        now_unix: i64,
        crypto: &dyn RTCCrypto,
        depth_below: usize,
        visited_subjects: &mut HashSet<Vec<u8>>,
    ) -> Result<usize, GovError> {
        let issuer_raw = cert.issuer().as_raw();
        let subject_dn = cert.subject().to_string();
        let issuer_dn = cert.issuer().to_string();
        let sig_oid = cert.signature_algorithm.algorithm.to_id_string();

        // First try chaining directly to a configured trust anchor.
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
                self.check_revocation(cert_der, cert, &anchor.der, now_unix)?;
                return Ok(depth_below);
            }
        }

        // Otherwise, walk up through a valid intermediate CA (bounded by MAX_INTERMEDIATE_DEPTH).
        if depth_below >= MAX_INTERMEDIATE_DEPTH {
            return Err(GovError::InvalidCertificateConstraint {
                subject: subject_dn,
                detail: format!(
                    "certificate chain exceeded maximum intermediate depth ({MAX_INTERMEDIATE_DEPTH})"
                ),
            });
        }

        let mut last_constraint_err: Option<GovError> = None;
        for &inter_der in intermediates {
            let Ok((_, inter_cert)) = X509Certificate::from_der(inter_der) else {
                continue;
            };
            if inter_cert.subject().as_raw() != issuer_raw {
                continue;
            }
            if visited_subjects.contains(inter_cert.subject().as_raw()) {
                continue;
            }

            let inter_key = CaKeyMaterial::from_cert(inter_der, &inter_cert);
            if verify_x509_signature(
                &inter_key,
                &sig_oid,
                cert.tbs_certificate.as_ref(),
                cert.signature_value.data.as_ref(),
                crypto,
            )
            .is_err()
            {
                continue;
            }

            // Enforce intermediate validity, BasicConstraints/pathLenConstraint/KeyUsage, and
            // optional CNSA 2.0 algorithm/SPKI policy.
            if let Err(err) = check_validity(&inter_cert, now_unix) {
                last_constraint_err = Some(err);
                continue;
            }
            if let Err(err) = check_intermediate_constraints(&inter_cert, depth_below) {
                last_constraint_err = Some(err);
                continue;
            }
            if self.require_cnsa_2_0_algorithms
                && let Err(err) = check_cnsa_2_0_cert_policy(&inter_cert)
            {
                last_constraint_err = Some(err);
                continue;
            }

            // Check revocation of `cert` against `inter_cert`'s CRL / OCSP.
            self.check_revocation(cert_der, cert, inter_der, now_unix)?;

            // Recurse up to verify `inter_cert` itself against a trust anchor (or higher CA).
            visited_subjects.insert(inter_cert.subject().as_raw().to_vec());
            let res = self.verify_chain_recursive(
                inter_der,
                &inter_cert,
                intermediates,
                now_unix,
                crypto,
                depth_below + 1,
                visited_subjects,
            );
            visited_subjects.remove(inter_cert.subject().as_raw());
            match res {
                Ok(total_depth) => return Ok(total_depth),
                Err(
                    err @ (GovError::CertificateRevoked { .. }
                    | GovError::StaleOrMissingRevocationData { .. }
                    | GovError::WeakCertificatePolicy { .. }
                    | GovError::InvalidCertificateConstraint { .. }
                    | GovError::CertificateExpiredOrNotYetValid { .. }),
                ) => return Err(err),
                Err(err) => {
                    last_constraint_err = Some(err);
                }
            }
        }

        if let Some(err) = last_constraint_err {
            return Err(err);
        }

        Err(GovError::UntrustedIssuer {
            subject: subject_dn,
            issuer: issuer_dn,
        })
    }

    fn check_revocation(
        &self,
        cert_der: &[u8],
        cert: &X509Certificate<'_>,
        issuer_der: &[u8],
        now_unix: i64,
    ) -> Result<(), GovError> {
        let issuer_raw = cert.issuer().as_raw();
        let subject_dn = cert.subject().to_string();
        let issuer_dn = cert.issuer().to_string();
        let serial_norm = normalize_serial(cert.raw_serial());
        let serial_hex = hex_upper(&serial_norm);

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

        if let Some(ocsp) = &self.ocsp_checker {
            match ocsp.check(cert_der, issuer_der, now_unix) {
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
        Ok(())
    }
}

fn check_validity(cert: &X509Certificate<'_>, now_unix: i64) -> Result<(), GovError> {
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if now_unix < not_before || now_unix > not_after {
        return Err(GovError::CertificateExpiredOrNotYetValid {
            subject: cert.subject().to_string(),
            now_unix,
            not_before,
            not_after,
        });
    }
    Ok(())
}

fn check_leaf_constraints(
    cert: &X509Certificate<'_>,
    required_eku: RequiredEku,
) -> Result<(), GovError> {
    let subject = cert.subject().to_string();

    if let Ok(Some(bc)) = cert.basic_constraints()
        && bc.value.ca
    {
        return Err(GovError::InvalidCertificateConstraint {
            subject,
            detail: "end-entity leaf certificate must not have BasicConstraints cA=true".to_owned(),
        });
    }

    if let Ok(Some(ku)) = cert.key_usage()
        && !ku.value.digital_signature()
    {
        return Err(GovError::InvalidCertificateConstraint {
            subject,
            detail: "leaf certificate KeyUsage lacks digitalSignature".to_owned(),
        });
    }

    if required_eku != RequiredEku::Any {
        let eku = cert.extended_key_usage().ok().flatten().ok_or_else(|| {
            GovError::InvalidCertificateConstraint {
                subject: subject.clone(),
                detail: format!(
                    "leaf certificate is missing ExtendedKeyUsage required by {required_eku:?}"
                ),
            }
        })?;
        let ok = match required_eku {
            RequiredEku::Any => true,
            RequiredEku::ServerAuth => eku.value.server_auth || eku.value.any,
            RequiredEku::ClientAuth => eku.value.client_auth || eku.value.any,
            RequiredEku::ServerOrClientAuth => {
                eku.value.server_auth || eku.value.client_auth || eku.value.any
            }
        };
        if !ok {
            return Err(GovError::InvalidCertificateConstraint {
                subject,
                detail: format!(
                    "leaf certificate ExtendedKeyUsage does not permit {required_eku:?}"
                ),
            });
        }
    }

    Ok(())
}

fn check_intermediate_constraints(
    cert: &X509Certificate<'_>,
    intermediates_below: usize,
) -> Result<(), GovError> {
    let subject = cert.subject().to_string();
    let bc = cert.basic_constraints().ok().flatten().ok_or_else(|| {
        GovError::InvalidCertificateConstraint {
            subject: subject.clone(),
            detail: "intermediate CA certificate is missing BasicConstraints extension".to_owned(),
        }
    })?;
    if !bc.value.ca {
        return Err(GovError::InvalidCertificateConstraint {
            subject,
            detail: "intermediate CA certificate has BasicConstraints cA=false".to_owned(),
        });
    }
    if let Some(path_len) = bc.value.path_len_constraint
        && intermediates_below > usize::try_from(path_len).unwrap_or(usize::MAX)
    {
        return Err(GovError::InvalidCertificateConstraint {
            subject,
            detail: format!(
                "intermediate CA pathLenConstraint={path_len} exceeded by {intermediates_below} subordinate CA(s)"
            ),
        });
    }
    if let Ok(Some(ku)) = cert.key_usage()
        && !ku.value.key_cert_sign()
    {
        return Err(GovError::InvalidCertificateConstraint {
            subject,
            detail: "intermediate CA KeyUsage lacks keyCertSign".to_owned(),
        });
    }
    Ok(())
}

fn check_cnsa_2_0_cert_policy(cert: &X509Certificate<'_>) -> Result<(), GovError> {
    let subject = cert.subject().to_string();
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    if !is_cnsa_2_0_sig_oid(&sig_oid) {
        return Err(GovError::WeakCertificatePolicy {
            subject,
            detail: format!(
                "signature algorithm OID {sig_oid} is not permitted under CNSA 2.0 (expected ML-DSA-87 or ECDSA-P384-SHA384)"
            ),
        });
    }
    if !is_cnsa_2_0_spki(cert) {
        let alg_oid = cert.public_key().algorithm.algorithm.to_id_string();
        return Err(GovError::WeakCertificatePolicy {
            subject,
            detail: format!(
                "subject public key algorithm OID {alg_oid} is not permitted under CNSA 2.0 (expected ML-DSA-87 or NIST P-384)"
            ),
        });
    }
    Ok(())
}

fn is_cnsa_2_0_sig_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.16.840.1.101.3.4.3.19" // id-ml-dsa-87 (FIPS 204 / RFC 9881)
            | "1.2.840.10045.4.3.3" // ecdsa-with-SHA384 (NIST P-384 transitional)
    )
}

fn is_cnsa_2_0_spki(cert: &X509Certificate<'_>) -> bool {
    let alg = &cert.public_key().algorithm;
    let alg_oid = alg.algorithm.to_id_string();
    if alg_oid == "2.16.840.1.101.3.4.3.19" {
        // FIPS 204 ML-DSA-87 public key
        return true;
    }
    if alg_oid == "1.2.840.10045.2.1" {
        // id-ecPublicKey: require namedCurve == secp384r1 (1.3.132.0.34)
        if let Some(params) = &alg.parameters
            && let Ok(curve_oid) = params.as_oid()
        {
            return curve_oid.to_id_string() == "1.3.132.0.34";
        }
    }
    false
}

fn verify_x509_signature(
    issuer: &CaKeyMaterial,
    sig_oid: &str,
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    crypto: &dyn RTCCrypto,
) -> Result<(), GovError> {
    let (scheme, key_bytes, encoding) = match sig_oid {
        // FIPS 204 ML-DSA-87 (RFC 9881)
        "2.16.840.1.101.3.4.3.19" => (
            SignatureScheme::MlDsa87,
            issuer.spki_key_bytes.as_slice(),
            PublicKeyEncoding::MlDsa87Raw,
        ),
        // ECDSA with SHA-384 (P-384)
        "1.2.840.10045.4.3.3" => (
            SignatureScheme::EcdsaP384Sha384,
            issuer.spki_key_bytes.as_slice(),
            PublicKeyEncoding::EcUncompressedPoint,
        ),
        // ECDSA with SHA-256 (P-256)
        "1.2.840.10045.4.3.2" => (
            SignatureScheme::EcdsaP256Sha256,
            issuer.spki_key_bytes.as_slice(),
            PublicKeyEncoding::EcUncompressedPoint,
        ),
        // RSA PKCS#1 v1.5 with SHA-256 / SHA-384 / SHA-512
        "1.2.840.113549.1.1.11" => (
            SignatureScheme::RsaPkcs1Sha256,
            issuer.spki_key_bytes.as_slice(),
            PublicKeyEncoding::RsaPkcs1Der,
        ),
        "1.2.840.113549.1.1.12" => (
            SignatureScheme::RsaPkcs1Sha384,
            issuer.spki_key_bytes.as_slice(),
            PublicKeyEncoding::RsaPkcs1Der,
        ),
        "1.2.840.113549.1.1.13" => (
            SignatureScheme::RsaPkcs1Sha512,
            issuer.spki_key_bytes.as_slice(),
            PublicKeyEncoding::RsaPkcs1Der,
        ),
        other => {
            let _ = (&issuer.spki_raw, &issuer.spki_alg_oid);
            return Err(GovError::WeakCertificatePolicy {
                subject: issuer.subject_dn.clone(),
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
