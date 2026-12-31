#ifndef RTCI_GOV_H
#define RTCI_GOV_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RtciGovAuditTrail RtciGovAuditTrail;
typedef struct RtciGovPkiVerifier RtciGovPkiVerifier;

/* Static version string — do NOT free. */
const char *rtci_gov_version(void);

/* Returns 1 if running inside a validated FIPS 140-3 crypto provider, else 0. */
int32_t rtci_gov_is_fips_mode(void);

/* Frees any JSON string returned by rtci_gov_* functions. */
void rtci_gov_string_free(char *ptr);

/* Verify runtime CNSA 2.0 / FIPS 140-3 posture. Returns JSON {"ok": ...} or {"error": ...}. */
char *rtci_gov_verify_runtime_posture_json(const char *profile, int32_t enforce_fips);

/* Export runtime CycloneDX 1.6 CBOM. Returns JSON {"ok": {...}} or {"error": ...}. */
char *rtci_gov_export_cbom_json(
    const char *profile,
    const char *service_name,
    const char *service_version);

/* NIST SP 800-53 SHA-384 hash-chained SIEM audit trail. */
RtciGovAuditTrail *rtci_gov_audit_trail_new(const char *service);
char *rtci_gov_audit_trail_record_json(
    RtciGovAuditTrail *trail,
    int64_t timestamp_unix,
    int32_t success,
    const char *event_json);
char *rtci_gov_audit_trail_head_hash(const RtciGovAuditTrail *trail);
char *rtci_gov_audit_trail_export_ndjson(const RtciGovAuditTrail *trail);
char *rtci_gov_audit_trail_verify_ndjson(const char *ndjson);
void rtci_gov_audit_trail_free(RtciGovAuditTrail *trail);

/* DoD PKI / Federal X.509 multi-tier chain + CRL verifier. */
RtciGovPkiVerifier *rtci_gov_pki_verifier_new(
    int32_t require_cnsa_2_0,
    int32_t require_crl,
    int32_t enforce_crl_freshness,
    const char *required_eku);
char *rtci_gov_pki_verifier_add_trust_anchors_pem(RtciGovPkiVerifier *verifier, const char *pem);
char *rtci_gov_pki_verifier_add_intermediate_cas_pem(RtciGovPkiVerifier *verifier, const char *pem);
char *rtci_gov_pki_verifier_add_crl_pem(RtciGovPkiVerifier *verifier, const char *pem);
char *rtci_gov_pki_verifier_verify_chain_pem(
    const RtciGovPkiVerifier *verifier,
    const char *chain_pem,
    int64_t now_unix);
void rtci_gov_pki_verifier_free(RtciGovPkiVerifier *verifier);

#ifdef __cplusplus
}
#endif

#endif /* RTCI_GOV_H */
