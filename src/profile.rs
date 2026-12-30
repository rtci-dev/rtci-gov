//! One-call US Federal & Defense cryptographic compliance profiles for `rtci`, `rtci-turn`,
//! and `rtci-sframe`.

use std::sync::Arc;

use rtci::crypto::{
    AeadAlgorithm, CryptoAlgorithm, HashAlgorithm, HmacAlgorithm, KeyExchangeAlgorithm,
    RTCCryptoProvider, SignatureScheme,
};
use rtci::peer_connection::configuration::setting_engine::{
    Cnsa20Policy, SettingEngine, SettingEngineBuilder,
};
use rtci::peer_connection::configuration::{
    RTCConfiguration, RTCConfigurationBuilder, RTCIceServer, RTCIceTransportPolicy,
};
use rtci::stun::password_algorithm::PASSWORD_ALGORITHM_SHA256;
use rtci_sframe::CipherSuite as SframeCipherSuite;
use rtci_turn::client::ClientConfig as TurnClientConfig;
use rtci_turn::server::{Server as TurnServer, TlsServerConfig as TurnTlsServerConfig};
use serde::{Deserialize, Serialize};

use crate::error::GovError;

/// Turnkey federal cryptographic compliance profiles mapping US mandates directly onto `rtci`,
/// `rtci-turn`, and `rtci-sframe` configurations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FederalProfile {
    /// **NSA CNSA 2.0 Strict Pure Post-Quantum (NSS / DoD 2027+ target):**
    /// - DTLS 1.3 only, pure FIPS 203 `ML-KEM-1024` (`0x0202`, zero classical ECDH)
    /// - FIPS 204 `ML-DSA-87` (`0x0906`) mutual peer authentication only
    /// - `TLS_AES_256_GCM_SHA384` + `SRTP_AEAD_AES_256_GCM` + SFrame `AES_256_GCM_SHA512_128`
    /// - `sha-384` SDP fingerprints only
    /// - Fail-closed FIPS 140-3 runtime enforcement (`with_require_fips(true)`)
    Cnsa20StrictPurePqc,

    /// **NSA CNSA 2.0 Strict Hybrid (NSS / DoD transition):**
    /// - DTLS 1.3 only, hybrid `SecP384r1MLKEM1024` (`0x11ED`)
    /// - FIPS 204 `ML-DSA-87` (`0x0906`) mutual peer authentication only
    /// - `TLS_AES_256_GCM_SHA384` + `SRTP_AEAD_AES_256_GCM` + SFrame `AES_256_GCM_SHA512_128`
    /// - Fail-closed FIPS 140-3 runtime enforcement (`with_require_fips(true)`)
    Cnsa20StrictHybrid,

    /// **NSA CNSA 2.0 Transitional (EO 14412 / OMB M-26-15 / DoD PKI P-384 interop):**
    /// - DTLS 1.3 only, hybrid `SecP384r1MLKEM1024` (`0x11ED`)
    /// - `ML-DSA-87` preferred; `ECDSA-P384-SHA384` permitted for existing DoD PKI certs
    /// - `TLS_AES_256_GCM_SHA384` + `SRTP_AEAD_AES_256_GCM` + SFrame `AES_256_GCM_SHA512_128`
    /// - Fail-closed FIPS 140-3 runtime enforcement (`with_require_fips(true)`)
    Cnsa20Transitional,

    /// **FedRAMP High FIPS 140-3 (Civilian Federal / GovCloud / Telehealth):**
    /// - Fail-closed FIPS 140-3 module boundary (`with_require_fips(true)`)
    /// - Prefers `SecP384r1MLKEM1024` + AES-256-GCM while allowing FIPS-approved browser interop
    ///   (TLS 1.3 / DTLS 1.3 + P-256/P-384 + AES-256-GCM/AES-128-GCM)
    FedRampHighFips,
}

/// Runtime compliance posture snapshot returned by [`FederalProfile::verify_runtime_posture`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePosture {
    /// Active profile identifier.
    pub profile: String,
    /// Name of the evaluated crypto provider.
    pub provider_name: String,
    /// Whether `rtci::crypto::providers::is_fips_mode()` reported active FIPS 140-3 mode.
    pub fips_mode_active: bool,
    /// Whether this profile requires FIPS 140-3 mode at runtime.
    pub fips_required: bool,
    /// Key exchange algorithm enforced by the profile.
    pub key_exchange: String,
    /// Peer signature scheme(s) permitted by the profile.
    pub allowed_signatures: Vec<String>,
    /// DTLS cipher suite(s) permitted by the profile.
    pub dtls_cipher_suites: Vec<String>,
    /// SRTP protection profile(s) permitted by the profile.
    pub srtp_profiles: Vec<String>,
    /// SFrame end-to-end encryption cipher suite.
    pub sframe_cipher_suite: String,
}

impl FederalProfile {
    /// Stable kebab-case identifier used in audit logs and CycloneDX CBOM properties.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cnsa20StrictPurePqc => "cnsa-2.0-strict-pure-pqc",
            Self::Cnsa20StrictHybrid => "cnsa-2.0-strict-hybrid",
            Self::Cnsa20Transitional => "cnsa-2.0-transitional",
            Self::FedRampHighFips => "fedramp-high-fips",
        }
    }

    /// Returns the underlying `rtci` [`Cnsa20Policy`], or `None` for [`Self::FedRampHighFips`].
    #[must_use]
    pub const fn cnsa_2_0_policy(self) -> Option<Cnsa20Policy> {
        match self {
            Self::Cnsa20StrictPurePqc => Some(Cnsa20Policy::strict_pure_pqc()),
            Self::Cnsa20StrictHybrid => Some(Cnsa20Policy::strict()),
            Self::Cnsa20Transitional => Some(Cnsa20Policy::transitional()),
            Self::FedRampHighFips => None,
        }
    }

    /// Returns `true` if this profile mandates fail-closed FIPS 140-3 enforcement.
    #[must_use]
    pub const fn requires_fips(self) -> bool {
        true
    }

    /// Returns the approved SFrame end-to-end media cipher suite for this profile (RFC 9605).
    #[must_use]
    pub const fn sframe_cipher_suite(self) -> SframeCipherSuite {
        SframeCipherSuite::Aes256GcmSha512_128
    }

    /// Applies this profile's DTLS, SRTP, and fail-closed FIPS controls to a
    /// [`SettingEngineBuilder`].
    ///
    /// Pass `enforce_fips = true` in production federal deployments (the default via
    /// [`build_setting_engine`](Self::build_setting_engine)). Setting `enforce_fips = false` is
    /// intended only for non-FIPS development/staging environments running `crypto-aws-lc-rs`.
    #[must_use]
    pub fn apply_to_setting_engine(
        self,
        mut builder: SettingEngineBuilder,
        enforce_fips: bool,
    ) -> SettingEngineBuilder {
        if let Some(policy) = self.cnsa_2_0_policy() {
            builder = builder.with_cnsa_2_0(policy);
        } else {
            builder = builder
                .dtls(|d| d.with_prefer_post_quantum_1024(true))
                .srtp(|s| s.with_cnsa_2_0());
        }
        builder.with_require_fips(enforce_fips)
    }

    /// Validates `provider` + FIPS 140-3 posture and returns a hardened [`SettingEngine`].
    pub fn build_setting_engine(
        self,
        provider: Arc<dyn RTCCryptoProvider>,
    ) -> Result<SettingEngine, GovError> {
        self.build_setting_engine_with_fips_enforcement(provider, self.requires_fips())
    }

    /// Like [`build_setting_engine`](Self::build_setting_engine), allowing non-FIPS staging runs
    /// to pass `enforce_fips = false` while still validating all CNSA 2.0 algorithm capabilities.
    pub fn build_setting_engine_with_fips_enforcement(
        self,
        provider: Arc<dyn RTCCryptoProvider>,
        enforce_fips: bool,
    ) -> Result<SettingEngine, GovError> {
        self.verify_runtime_posture(provider.as_ref(), enforce_fips)?;
        let builder = SettingEngineBuilder::new().with_crypto_provider(provider);
        Ok(self.apply_to_setting_engine(builder, enforce_fips).build())
    }

    /// Hardens a sans-I/O `rtci-turn` [`TurnServer`] for federal compliance:
    /// refuses legacy MD5 password derivation and HMAC-SHA1 `MESSAGE-INTEGRITY`, enforcing
    /// RFC 8489 `PASSWORD-ALGORITHM = SHA-256` and `MESSAGE-INTEGRITY-SHA256`.
    #[must_use]
    pub fn apply_to_turn_server(self, server: TurnServer) -> TurnServer {
        server.with_require_sha256_auth(true)
    }

    /// Hardens a sans-I/O `rtci-turn` [`TurnClientConfig`] for federal compliance: locks client
    /// long-term credential negotiation exclusively to RFC 8489 `PASSWORD-ALGORITHM = SHA-256`
    /// (`0x0002`), preventing downgrade to MD5.
    #[must_use]
    pub fn apply_to_turn_client(self, mut cfg: TurnClientConfig) -> TurnClientConfig {
        cfg.password_algorithms = vec![PASSWORD_ALGORITHM_SHA256];
        cfg
    }

    /// Builds a SCIF / zero-LAN-leakage [`RTCConfiguration`] locked to
    /// [`RTCIceTransportPolicy::Relay`] so internal enclave host addresses are never gathered or
    /// disclosed via ICE/STUN candidates (compatible with OMB M-21-07 IPv6-only & dual-stack
    /// `turns:` relays).
    #[must_use]
    pub fn scif_relay_only_ice_config(self, ice_servers: Vec<RTCIceServer>) -> RTCConfiguration {
        RTCConfigurationBuilder::new()
            .with_ice_servers(ice_servers)
            .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
            .build()
    }

    /// Hardens a `turns:` [`TurnTlsServerConfig`] for federal compliance (TLS 1.3-only,
    /// `TLS_AES_256_GCM_SHA384`, and optional fail-closed FIPS 140-3 enforcement).
    #[must_use]
    pub fn apply_to_turn_tls(
        self,
        cfg: TurnTlsServerConfig,
        enforce_fips: bool,
    ) -> TurnTlsServerConfig {
        let cfg = match self {
            Self::Cnsa20StrictPurePqc | Self::Cnsa20StrictHybrid | Self::Cnsa20Transitional => {
                cfg.with_cnsa_2_0()
            }
            Self::FedRampHighFips => cfg.with_tls13_only(true),
        };
        cfg.with_require_fips(enforce_fips)
    }

    /// Verifies that the running binary and `provider` satisfy every cryptographic requirement of
    /// this profile, returning an auditable [`RuntimePosture`] summary.
    pub fn verify_runtime_posture(
        self,
        provider: &dyn RTCCryptoProvider,
        enforce_fips: bool,
    ) -> Result<RuntimePosture, GovError> {
        let fips_mode_active = rtci::crypto::providers::is_fips_mode();
        if enforce_fips && !fips_mode_active {
            return Err(GovError::FipsModeRequired {
                profile: self.as_str(),
            });
        }

        let crypto = provider.crypto();
        let mut required: Vec<(CryptoAlgorithm, &'static str)> = vec![
            (
                CryptoAlgorithm::Aead(AeadAlgorithm::Aes256Gcm),
                "AES-256-GCM",
            ),
            (CryptoAlgorithm::Hash(HashAlgorithm::Sha384), "SHA-384"),
            (CryptoAlgorithm::Hmac(HmacAlgorithm::Sha384), "HMAC-SHA-384"),
        ];

        match self {
            Self::Cnsa20StrictPurePqc => {
                required.push((
                    CryptoAlgorithm::KeyExchange(KeyExchangeAlgorithm::MlKem1024),
                    "FIPS 203 ML-KEM-1024",
                ));
                required.push((
                    CryptoAlgorithm::Signature(SignatureScheme::MlDsa87),
                    "FIPS 204 ML-DSA-87",
                ));
            }
            Self::Cnsa20StrictHybrid | Self::Cnsa20Transitional => {
                required.push((
                    CryptoAlgorithm::KeyExchange(KeyExchangeAlgorithm::SecP384r1MlKem1024),
                    "SecP384r1MLKEM1024",
                ));
                required.push((
                    CryptoAlgorithm::Signature(SignatureScheme::MlDsa87),
                    "FIPS 204 ML-DSA-87",
                ));
            }
            Self::FedRampHighFips => {
                required.push((
                    CryptoAlgorithm::KeyExchange(KeyExchangeAlgorithm::P384),
                    "NIST P-384",
                ));
                required.push((
                    CryptoAlgorithm::Signature(SignatureScheme::EcdsaP384Sha384),
                    "ECDSA-P384-SHA384",
                ));
            }
        }

        for (alg, label) in required {
            if !crypto.supports(alg) {
                return Err(GovError::UnsupportedAlgorithm {
                    profile: self.as_str(),
                    provider: provider.name(),
                    algorithm: label,
                });
            }
        }

        let (key_exchange, allowed_signatures, dtls_cipher_suites) = match self {
            Self::Cnsa20StrictPurePqc => (
                "MLKEM1024 (0x0202)".to_owned(),
                vec!["ML-DSA-87 (0x0906)".to_owned()],
                vec!["TLS_AES_256_GCM_SHA384".to_owned()],
            ),
            Self::Cnsa20StrictHybrid => (
                "SecP384r1MLKEM1024 (0x11ED)".to_owned(),
                vec!["ML-DSA-87 (0x0906)".to_owned()],
                vec!["TLS_AES_256_GCM_SHA384".to_owned()],
            ),
            Self::Cnsa20Transitional => (
                "SecP384r1MLKEM1024 (0x11ED)".to_owned(),
                vec![
                    "ML-DSA-87 (0x0906)".to_owned(),
                    "ECDSA-P384-SHA384 (0x0503)".to_owned(),
                ],
                vec!["TLS_AES_256_GCM_SHA384".to_owned()],
            ),
            Self::FedRampHighFips => (
                "SecP384r1MLKEM1024 / NIST P-384 / P-256".to_owned(),
                vec![
                    "ML-DSA-87 (0x0906)".to_owned(),
                    "ECDSA-P384-SHA384 (0x0503)".to_owned(),
                    "ECDSA-P256-SHA256 (0x0403)".to_owned(),
                ],
                vec![
                    "TLS_AES_256_GCM_SHA384".to_owned(),
                    "TLS_AES_128_GCM_SHA256".to_owned(),
                ],
            ),
        };

        Ok(RuntimePosture {
            profile: self.as_str().to_owned(),
            provider_name: provider.name().to_owned(),
            fips_mode_active,
            fips_required: enforce_fips,
            key_exchange,
            allowed_signatures,
            dtls_cipher_suites,
            srtp_profiles: vec!["SRTP_AEAD_AES_256_GCM".to_owned()],
            sframe_cipher_suite: "AES_256_GCM_SHA512_128".to_owned(),
        })
    }
}
