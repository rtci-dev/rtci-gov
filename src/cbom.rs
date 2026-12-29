//! Runtime CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON exporter.
//!
//! Emits a live CycloneDX 1.6 CBOM reflecting the active [`FederalProfile`], runtime FIPS 140-3
//! module status (`rtci::crypto::providers::is_fips_mode()`), and approved cryptographic assets
//! for CISA, OMB M-26-15, NIST IR 8547, and continuous-monitoring (ConMon) pipelines.

use serde_json::{Value, json};

use crate::error::GovError;
use crate::profile::FederalProfile;

/// Exports a CycloneDX 1.6 CBOM JSON document describing the live cryptographic posture of
/// `service_name` (`service_version`) running under `profile`.
pub fn export_runtime_cbom(
    profile: FederalProfile,
    service_name: &str,
    service_version: &str,
) -> Result<String, GovError> {
    let doc = build_runtime_cbom_value(profile, service_name, service_version);
    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Builds the structured CycloneDX 1.6 CBOM [`serde_json::Value`].
#[must_use]
pub fn build_runtime_cbom_value(
    profile: FederalProfile,
    service_name: &str,
    service_version: &str,
) -> Value {
    let fips_active = rtci::crypto::providers::is_fips_mode();
    let cert_level = if fips_active {
        json!(["fips140-3-l1"])
    } else {
        json!(["none"])
    };

    let mut components = Vec::new();

    match profile {
        FederalProfile::Cnsa20StrictPurePqc => {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": "alg:ml-kem-1024",
                "name": "ML-KEM-1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.4.3",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "1024",
                        "nistQuantumSecurityLevel": 5,
                        "classicalSecurityLevel": 256,
                        "certificationLevel": cert_level,
                        "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"]
                    }
                }
            }));
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": "alg:ml-dsa-87",
                "name": "ML-DSA-87",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.3.19",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "87",
                        "nistQuantumSecurityLevel": 5,
                        "classicalSecurityLevel": 256,
                        "certificationLevel": cert_level,
                        "cryptoFunctions": ["keygen", "sign", "verify"]
                    }
                }
            }));
        }
        FederalProfile::Cnsa20StrictHybrid | FederalProfile::Cnsa20Transitional => {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": "alg:secp384r1-mlkem1024",
                "name": "SecP384r1MLKEM1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "combiner",
                        "parameterSetIdentifier": "1024",
                        "nistQuantumSecurityLevel": 5,
                        "classicalSecurityLevel": 192,
                        "certificationLevel": cert_level,
                        "cryptoFunctions": ["keygen", "encapsulate", "decapsulate", "keyagree"]
                    }
                }
            }));
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": "alg:ml-dsa-87",
                "name": "ML-DSA-87",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.3.19",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "87",
                        "nistQuantumSecurityLevel": 5,
                        "classicalSecurityLevel": 256,
                        "certificationLevel": cert_level,
                        "cryptoFunctions": ["keygen", "sign", "verify"]
                    }
                }
            }));
            if matches!(profile, FederalProfile::Cnsa20Transitional) {
                components.push(json!({
                    "type": "cryptographic-asset",
                    "bom-ref": "alg:ecdsa-p384-sha384",
                    "name": "ECDSA-P384-SHA384",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "oid": "1.2.840.10045.4.3.3",
                        "algorithmProperties": {
                            "primitive": "signature",
                            "parameterSetIdentifier": "384",
                            "nistQuantumSecurityLevel": 0,
                            "classicalSecurityLevel": 192,
                            "certificationLevel": cert_level,
                            "cryptoFunctions": ["keygen", "sign", "verify"]
                        }
                    }
                }));
            }
        }
        FederalProfile::FedRampHighFips => {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": "alg:secp384r1-mlkem1024",
                "name": "SecP384r1MLKEM1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "combiner",
                        "parameterSetIdentifier": "1024",
                        "nistQuantumSecurityLevel": 5,
                        "classicalSecurityLevel": 192,
                        "certificationLevel": cert_level
                    }
                }
            }));
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": "alg:ecdsa-p384-sha384",
                "name": "ECDSA-P384-SHA384",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.10045.4.3.3",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "384",
                        "classicalSecurityLevel": 192,
                        "certificationLevel": cert_level
                    }
                }
            }));
        }
    }

    components.push(json!({
        "type": "cryptographic-asset",
        "bom-ref": "alg:aes-256-gcm",
        "name": "AES-256-GCM",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "2.16.840.1.101.3.4.1.46",
            "algorithmProperties": {
                "primitive": "ae",
                "mode": "gcm",
                "parameterSetIdentifier": "256",
                "nistQuantumSecurityLevel": 5,
                "classicalSecurityLevel": 256,
                "certificationLevel": cert_level,
                "cryptoFunctions": ["encrypt", "decrypt", "tag"]
            }
        }
    }));
    components.push(json!({
        "type": "cryptographic-asset",
        "bom-ref": "alg:sha-384",
        "name": "SHA-384",
        "cryptoProperties": {
            "assetType": "algorithm",
            "oid": "2.16.840.1.101.3.4.2.2",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "384",
                "nistQuantumSecurityLevel": 5,
                "classicalSecurityLevel": 192,
                "certificationLevel": cert_level,
                "cryptoFunctions": ["digest"]
            }
        }
    }));

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": service_name,
                "version": service_version,
                "properties": [
                    { "name": "rtci-gov:profile", "value": profile.as_str() },
                    { "name": "rtci-gov:fips-140-3-active", "value": if fips_active { "true" } else { "false" } },
                    { "name": "rtci-gov:sframe-suite", "value": "AES_256_GCM_SHA512_128" }
                ]
            }
        },
        "components": components
    })
}
