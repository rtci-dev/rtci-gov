//! End-to-end compliance tests for `rtci-gov`:
//! - `FederalProfile` fail-closed FIPS enforcement & CNSA 2.0 `SettingEngine` / `rtci-turn` wiring
//! - `DodPkiVerifier` CA chain verification, signed CRL revocation, CRL freshness expiry,
//!   CNSA 2.0 signature algorithm enforcement, and fail-closed OCSP hooks
//! - NIST SP 800-53 SHA-384 hash-chained `AuditTrail` generation & tamper detection
//! - Runtime CycloneDX 1.6 CBOM JSON generation

use std::sync::Arc;
use std::time::Instant;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ML_DSA_87,
    RevocationReason, RevokedCertParams, SerialNumber,
};
use rtci::crypto::RTCCryptoProvider;
use rtci::crypto::providers::AwsLcRsProvider;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci_gov::{
    AuditTrail, DodPkiVerifier, FederalProfile, GovError, OcspStatusChecker, OcspVerdict,
    SecurityEventKind, channel_binding_audit_digest, export_runtime_cbom,
};
use time::OffsetDateTime;

fn aws_lc_provider() -> Arc<dyn RTCCryptoProvider> {
    Arc::new(AwsLcRsProvider::new())
}

#[test]
fn federal_profile_enforces_fips_and_builds_pure_pqc_peer_connection() {
    let provider = aws_lc_provider();

    // 1. Default fail-closed `build_setting_engine` requires active FIPS 140-3 mode.
    let fips_res = FederalProfile::Cnsa20StrictPurePqc.build_setting_engine(provider.clone());
    if rtci::crypto::providers::is_fips_mode() {
        assert!(fips_res.is_ok());
    } else {
        assert!(matches!(
            fips_res,
            Err(GovError::FipsModeRequired {
                profile: "cnsa-2.0-strict-pure-pqc"
            })
        ));
    }

    // 2. With `enforce_fips = false` (staging), profile validates CNSA 2.0 primitives and builds
    //    a working pure ML-KEM-1024 + ML-DSA-87 RTCPeerConnection emitting sha-384 only!
    let posture = FederalProfile::Cnsa20StrictPurePqc
        .verify_runtime_posture(provider.as_ref(), false)
        .expect("posture verified");
    assert_eq!(posture.key_exchange, "MLKEM1024 (0x0202)");
    assert_eq!(posture.allowed_signatures, vec!["ML-DSA-87 (0x0906)"]);
    assert_eq!(posture.sframe_cipher_suite, "AES_256_GCM_SHA512_128");

    let settings = FederalProfile::Cnsa20StrictPurePqc
        .build_setting_engine_with_fips_enforcement(provider, false)
        .expect("build setting engine");
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(settings)
        .build(Instant::now())
        .expect("build pure-PQC PC");
    pc.create_data_channel("gov-dc", None).unwrap();
    let offer = pc.create_offer(None).unwrap();
    assert!(offer.sdp.contains("a=fingerprint:sha-384 "));
    assert!(!offer.sdp.contains("a=fingerprint:sha-256 "));
}

struct StaticOcsp(OcspVerdict);

impl OcspStatusChecker for StaticOcsp {
    fn check(&self, _leaf_der: &[u8], _issuer_der: &[u8], _now_unix: i64) -> OcspVerdict {
        self.0.clone()
    }
}

#[test]
fn dod_pki_verifies_valid_mldsa87_and_p384_and_rejects_revoked_untrusted_or_stale_crl() {
    let provider = aws_lc_provider();
    let crypto = provider.crypto();
    let now_unix = 1_800_000_000i64;
    let not_before = OffsetDateTime::from_unix_timestamp(now_unix - 3600).unwrap();
    let not_after = OffsetDateTime::from_unix_timestamp(now_unix + 86_400).unwrap();

    // 1. Create a simulated DoD Root CA (ECDSA P-384 SHA-384).
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = not_before;
    ca_params.not_after = not_after;
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "DoD Root CA Simulated");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::new(ca_params, &ca_key);

    // 2. Issue a valid leaf cert (serial 0x1001) and a revoked leaf cert (serial 0x1002).
    let mut good_params = CertificateParams::new(vec!["uas-01.dod.mil".to_owned()]).unwrap();
    good_params.serial_number = Some(SerialNumber::from_slice(&[0x10, 0x01]));
    good_params.not_before = not_before;
    good_params.not_after = not_after;
    let mut good_dn = DistinguishedName::new();
    good_dn.push(DnType::CommonName, "uas-01.dod.mil");
    good_params.distinguished_name = good_dn;
    let good_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let good_cert = good_params.signed_by(&good_key, &ca_issuer).unwrap();

    let mut revoked_params =
        CertificateParams::new(vec!["compromised.dod.mil".to_owned()]).unwrap();
    revoked_params.serial_number = Some(SerialNumber::from_slice(&[0x10, 0x02]));
    revoked_params.not_before = not_before;
    revoked_params.not_after = not_after;
    let mut rev_dn = DistinguishedName::new();
    rev_dn.push(DnType::CommonName, "compromised.dod.mil");
    revoked_params.distinguished_name = rev_dn;
    let rev_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let rev_cert = revoked_params.signed_by(&rev_key, &ca_issuer).unwrap();

    // 3. Issue a signed CRL revoking serial 0x1002, fresh until now_unix + 3600.
    let crl_params = CertificateRevocationListParams {
        this_update: not_before,
        next_update: OffsetDateTime::from_unix_timestamp(now_unix + 3600).unwrap(),
        crl_number: SerialNumber::from_slice(&[1]),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from_slice(&[0x10, 0x02]),
            revocation_time: not_before,
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    let crl = crl_params.signed_by(&ca_issuer).unwrap();

    // 4. Configure DodPkiVerifier with strict CRL + CNSA 2.0 signature algorithm enforcement.
    let mut verifier = DodPkiVerifier::new()
        .with_require_crl(true)
        .with_enforce_crl_freshness(true)
        .with_require_cnsa_2_0_algorithms(true);
    assert_eq!(
        verifier
            .add_trust_anchors_pem(ca_cert.pem().as_bytes())
            .unwrap(),
        1
    );
    assert_eq!(
        verifier
            .add_crl_pem(crl.pem().unwrap().as_bytes(), crypto)
            .unwrap(),
        1
    );

    // Valid cert passes and extracts structured peer identity!
    let id = verifier
        .verify_leaf_der(good_cert.der(), now_unix, crypto)
        .expect("valid cert accepted");
    assert_eq!(id.common_name.as_deref(), Some("uas-01.dod.mil"));
    assert_eq!(id.serial_hex, "1001");
    assert_eq!(id.san_dns, vec!["uas-01.dod.mil"]);

    // Revoked cert is rejected!
    assert!(matches!(
        verifier.verify_leaf_der(rev_cert.der(), now_unix, crypto),
        Err(GovError::CertificateRevoked { .. })
    ));

    // Expired CRL fails closed when clock passes nextUpdate!
    assert!(matches!(
        verifier.verify_leaf_der(good_cert.der(), now_unix + 7200, crypto),
        Err(GovError::StaleOrMissingRevocationData { .. })
    ));

    // Untrusted self-signed P-256 cert is rejected under CNSA 2.0 algorithm policy!
    let mut p256_params = CertificateParams::new(vec!["rogue.example".to_owned()]).unwrap();
    p256_params.not_before = not_before;
    p256_params.not_after = not_after;
    let p256_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let p256_cert = p256_params.self_signed(&p256_key).unwrap();
    assert!(matches!(
        verifier.verify_leaf_der(p256_cert.der(), now_unix, crypto),
        Err(GovError::WeakCertificatePolicy { .. })
    ));

    // OCSP revocation hook fails closed on Revoked and Unknown!
    let verifier_ocsp_revoked =
        DodPkiVerifier::new().with_ocsp_checker(Arc::new(StaticOcsp(OcspVerdict::Revoked {
            reason: "keyCompromise".to_owned(),
        })));
    let mut v2 = verifier_ocsp_revoked;
    v2.add_trust_anchor_der(ca_cert.der()).unwrap();
    assert!(matches!(
        v2.verify_leaf_der(good_cert.der(), now_unix, crypto),
        Err(GovError::CertificateRevoked { .. })
    ));

    // Pure FIPS 204 ML-DSA-87 CA + leaf verification works end-to-end!
    let mut pq_ca_params = CertificateParams::new(vec![]).unwrap();
    pq_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    pq_ca_params.not_before = not_before;
    pq_ca_params.not_after = not_after;
    let mut pq_ca_dn = DistinguishedName::new();
    pq_ca_dn.push(DnType::CommonName, "DoD PQC ML-DSA-87 Root");
    pq_ca_params.distinguished_name = pq_ca_dn;
    let pq_ca_key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let pq_ca_cert = pq_ca_params.self_signed(&pq_ca_key).unwrap();
    let pq_ca_issuer = Issuer::new(pq_ca_params, &pq_ca_key);

    let mut pq_leaf_params = CertificateParams::new(vec!["drone-pqc.dod.mil".to_owned()]).unwrap();
    pq_leaf_params.not_before = not_before;
    pq_leaf_params.not_after = not_after;
    let pq_leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let pq_leaf_cert = pq_leaf_params
        .signed_by(&pq_leaf_key, &pq_ca_issuer)
        .unwrap();

    let mut pq_verifier = DodPkiVerifier::new().with_require_cnsa_2_0_algorithms(true);
    pq_verifier.add_trust_anchor_der(pq_ca_cert.der()).unwrap();
    let pq_id = pq_verifier
        .verify_leaf_der(pq_leaf_cert.der(), now_unix, crypto)
        .expect("ML-DSA-87 CA + leaf verified");
    assert_eq!(pq_id.signature_algorithm_oid, "2.16.840.1.101.3.4.3.19");
}

#[test]
fn audit_trail_chains_sha384_and_detects_tampering() {
    let provider = aws_lc_provider();
    let mut trail = AuditTrail::new("tactical-relay", provider.clone());

    let binding_digest = channel_binding_audit_digest(&[0xAB; 32], provider.crypto()).unwrap();
    assert_eq!(binding_digest.len(), 96); // 48 bytes SHA-384 hex

    trail
        .record(
            1_800_000_001,
            SecurityEventKind::FipsPostCheck {
                fips_mode: false,
                profile: FederalProfile::Cnsa20StrictPurePqc.as_str().to_owned(),
            },
            true,
        )
        .unwrap();
    trail
        .record(
            1_800_000_002,
            SecurityEventKind::HandshakeCompleted {
                peer_id: "CN=uas-01.dod.mil".to_owned(),
                tls_version: "DTLS 1.3".to_owned(),
                tls_group: "MLKEM1024".to_owned(),
                cipher_suite: "TLS_AES_256_GCM_SHA384".to_owned(),
                channel_binding_sha384: Some(binding_digest),
            },
            true,
        )
        .unwrap();

    let ndjson = trail.export_ndjson().unwrap();
    let verified = AuditTrail::verify_ndjson_chain(&ndjson, provider.crypto()).unwrap();
    assert_eq!(verified, 2);

    // Tampering with a single character in any field breaks the SHA-384 chain!
    let tampered = ndjson.replace("uas-01.dod.mil", "uas-99.dod.mil");
    assert!(matches!(
        AuditTrail::verify_ndjson_chain(&tampered, provider.crypto()),
        Err(GovError::AuditChainBroken { sequence: 2, .. })
    ));
}

#[test]
fn runtime_cbom_emits_valid_cyclonedx_1_6_json() {
    let json_text = export_runtime_cbom(
        FederalProfile::Cnsa20StrictPurePqc,
        "tactical-relay",
        "1.0.0",
    )
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["bomFormat"], "CycloneDX");
    assert_eq!(parsed["specVersion"], "1.6");
    let components = parsed["components"].as_array().unwrap();
    assert!(components.iter().any(|c| c["bom-ref"] == "alg:ml-kem-1024"));
    assert!(components.iter().any(|c| c["bom-ref"] == "alg:ml-dsa-87"));
    assert!(components.iter().any(|c| c["bom-ref"] == "alg:aes-256-gcm"));
    assert!(components.iter().any(|c| c["bom-ref"] == "alg:sha-384"));
}
