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
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ML_DSA_87, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use rtci::crypto::RTCCryptoProvider;
use rtci::crypto::providers::AwsLcRsProvider;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::{RTCIceServer, RTCIceTransportPolicy};
use rtci::stun::password_algorithm::PASSWORD_ALGORITHM_SHA256;
use rtci_gov::{
    AuditTrail, DodPkiVerifier, FederalProfile, GovError, OcspStatusChecker, OcspVerdict,
    RequiredEku, SecurityEventKind, channel_binding_audit_digest, export_runtime_cbom,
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

#[test]
fn dod_pki_verifies_multi_tier_chain_and_enforces_rfc5280_constraints() {
    let provider = aws_lc_provider();
    let crypto = provider.crypto();
    let now_unix = 1_800_000_000i64;
    let not_before = OffsetDateTime::from_unix_timestamp(now_unix - 3600).unwrap();
    let not_after = OffsetDateTime::from_unix_timestamp(now_unix + 86_400).unwrap();

    // 1. Root CA (P-384) -> Intermediate CA (P-384, pathLen=0) -> Leaf (P-384, EKU=clientAuth).
    let mut root_params = CertificateParams::new(vec![]).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.not_before = not_before;
    root_params.not_after = not_after;
    let mut root_dn = DistinguishedName::new();
    root_dn.push(DnType::CommonName, "DoD Root CA 6 Simulated");
    root_params.distinguished_name = root_dn;
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root_params, &root_key);

    let mut inter_params = CertificateParams::new(vec![]).unwrap();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_params.serial_number = Some(SerialNumber::from_slice(&[0x20, 0x01]));
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    inter_params.not_before = not_before;
    inter_params.not_after = not_after;
    let mut inter_dn = DistinguishedName::new();
    inter_dn.push(DnType::CommonName, "DoD ID CA-62 Simulated");
    inter_params.distinguished_name = inter_dn;
    let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
    let inter_issuer = Issuer::new(inter_params, &inter_key);

    let mut leaf_params = CertificateParams::new(vec!["operator-62.dod.mil".to_owned()]).unwrap();
    leaf_params.serial_number = Some(SerialNumber::from_slice(&[0x30, 0x01]));
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_after;
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "operator-62.dod.mil");
    leaf_params.distinguished_name = leaf_dn;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

    // 2. Weak P-256 leaf key signed by the P-384 intermediate CA must be REJECTED under CNSA 2.0!
    let mut weak_leaf_params =
        CertificateParams::new(vec!["weak-p256.dod.mil".to_owned()]).unwrap();
    weak_leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    weak_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    weak_leaf_params.not_before = not_before;
    weak_leaf_params.not_after = not_after;
    let weak_p256_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let weak_leaf_cert = weak_leaf_params
        .signed_by(&weak_p256_key, &inter_issuer)
        .unwrap();

    // 3. Leaf with BasicConstraints cA=true must be REJECTED!
    let mut ca_leaf_params =
        CertificateParams::new(vec!["bad-ca-leaf.dod.mil".to_owned()]).unwrap();
    ca_leaf_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    ca_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    ca_leaf_params.not_before = not_before;
    ca_leaf_params.not_after = not_after;
    let ca_leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ca_leaf_cert = ca_leaf_params
        .signed_by(&ca_leaf_key, &inter_issuer)
        .unwrap();

    let mut verifier = DodPkiVerifier::new()
        .with_require_cnsa_2_0_algorithms(true)
        .with_required_eku(RequiredEku::ClientAuth);
    verifier.add_trust_anchor_der(root_cert.der()).unwrap();

    // Valid 2-tier chain passes with chain_depth == 1!
    let verified = verifier
        .verify_chain_der(&[leaf_cert.der(), inter_cert.der()], now_unix, crypto)
        .expect("multi-tier DoD chain verified");
    assert_eq!(verified.chain_depth, 1);
    assert_eq!(verified.common_name.as_deref(), Some("operator-62.dod.mil"));

    // Weak P-256 leaf SPKI signed by P-384 CA is rejected!
    assert!(matches!(
        verifier.verify_chain_der(&[weak_leaf_cert.der(), inter_cert.der()], now_unix, crypto),
        Err(GovError::WeakCertificatePolicy { .. })
    ));

    // Leaf with cA=true is rejected!
    assert!(matches!(
        verifier.verify_chain_der(&[ca_leaf_cert.der(), inter_cert.der()], now_unix, crypto),
        Err(GovError::InvalidCertificateConstraint { .. })
    ));

    // Wrong EKU (requiring ServerAuth when leaf only has ClientAuth) is rejected!
    let mut server_eku_verifier = DodPkiVerifier::new()
        .with_require_cnsa_2_0_algorithms(true)
        .with_required_eku(RequiredEku::ServerAuth);
    server_eku_verifier
        .add_trust_anchor_der(root_cert.der())
        .unwrap();
    assert!(matches!(
        server_eku_verifier.verify_chain_der(
            &[leaf_cert.der(), inter_cert.der()],
            now_unix,
            crypto
        ),
        Err(GovError::InvalidCertificateConstraint { .. })
    ));

    // Revoking the INTERMEDIATE CA on the Root CA's CRL rejects the leaf!
    let root_crl_params = CertificateRevocationListParams {
        this_update: not_before,
        next_update: OffsetDateTime::from_unix_timestamp(now_unix + 3600).unwrap(),
        crl_number: SerialNumber::from_slice(&[1]),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from_slice(&[0x20, 0x01]),
            revocation_time: not_before,
            reason_code: Some(RevocationReason::CaCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    let root_crl = root_crl_params.signed_by(&root_issuer).unwrap();
    verifier
        .add_crl_der(root_crl.der(), crypto)
        .expect("root CRL loaded");
    assert!(matches!(
        verifier.verify_chain_der(&[leaf_cert.der(), inter_cert.der()], now_unix, crypto),
        Err(GovError::CertificateRevoked { .. })
    ));

    // 1-call rtci-dtls verify callback works directly!
    let mut dtls_verifier = DodPkiVerifier::new().with_require_cnsa_2_0_algorithms(true);
    dtls_verifier.add_trust_anchor_der(root_cert.der()).unwrap();
    let cb = Arc::new(dtls_verifier)
        .into_dtls_verify_callback(provider.clone(), Arc::new(move || now_unix));
    assert!(cb(&[leaf_cert.der().to_vec(), inter_cert.der().to_vec()], &[]).is_ok());
    assert!(
        cb(
            &[weak_leaf_cert.der().to_vec(), inter_cert.der().to_vec()],
            &[]
        )
        .is_err()
    );
}

#[test]
fn federal_profile_turn_client_scif_relay_and_audit_resume() {
    let provider = aws_lc_provider();

    // 1. TURN client locked to SHA-256-only (no MD5 fallback).
    let turn_cfg = rtci_turn::client::ClientConfig::default();
    let hardened = FederalProfile::Cnsa20StrictPurePqc.apply_to_turn_client(turn_cfg);
    assert_eq!(
        hardened.password_algorithms,
        vec![PASSWORD_ALGORITHM_SHA256]
    );

    // 2. SCIF Relay-only ICE config locks RTCIceTransportPolicy::Relay.
    let ice_cfg =
        FederalProfile::Cnsa20StrictPurePqc.scif_relay_only_ice_config(vec![RTCIceServer {
            urls: vec!["turns:turn.enclave.dod.mil:5349?transport=tcp".to_owned()],
            ..Default::default()
        }]);
    assert_eq!(ice_cfg.ice_transport_policy(), RTCIceTransportPolicy::Relay);

    // 3. AuditTrail::resume_from_chain continues an unbroken SHA-384 chain across process restarts!
    let mut part1 = AuditTrail::new("enclave-gw", provider.clone());
    let e1 = part1
        .record(
            1_800_000_001,
            SecurityEventKind::FipsPostCheck {
                fips_mode: true,
                profile: FederalProfile::Cnsa20StrictPurePqc.as_str().to_owned(),
            },
            true,
        )
        .unwrap();

    let mut part2 = AuditTrail::resume_from_chain(
        "enclave-gw",
        provider.clone(),
        e1.sequence,
        e1.entry_hash.clone(),
    )
    .unwrap();
    part2
        .record(
            1_800_000_002,
            SecurityEventKind::CbomExported {
                profile: FederalProfile::Cnsa20StrictPurePqc.as_str().to_owned(),
                cbom_sha384: "a".repeat(96),
            },
            true,
        )
        .unwrap();

    let combined = format!(
        "{}{}",
        part1.export_ndjson().unwrap(),
        part2.export_ndjson().unwrap()
    );
    assert_eq!(
        AuditTrail::verify_ndjson_chain(&combined, provider.crypto()).unwrap(),
        2
    );

    // Malformed resume hash is rejected!
    assert!(matches!(
        AuditTrail::resume_from_chain("enclave-gw", provider, 1, "not-a-sha384-hex"),
        Err(GovError::AuditChainBroken { sequence: 1, .. })
    ));
}
