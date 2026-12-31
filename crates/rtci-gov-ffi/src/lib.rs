//! C ABI shared library (`librtci_gov_ffi.{so,dylib,dll}`) exposing [`rtci_gov`] for Dodo,
//! Denext, Deno (`Deno.dlopen`), Node-API, Python `ctypes`, Go `cgo`, and C/C++ hosts.
//!
//! Every function returning `*mut c_char` yields a UTF-8 JSON envelope (`{"ok": ...}` or
//! `{"error": "..."}`) allocated by Rust that the caller MUST free via [`rtci_gov_string_free`].
//!
//! Dual-licensed under `AGPL-3.0-only` or the Brainwires Commercial Federal License
//! (`COMMERCIAL_LICENSE.md`).

#![warn(missing_docs)]

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use rtci::crypto::{RTCCryptoProvider, providers::AwsLcRsProvider};
use rtci_gov::{
    AuditTrail, DodPkiVerifier, FederalProfile, RequiredEku, SecurityEventKind, export_runtime_cbom,
};
use serde_json::{Value, json};

const VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Opaque handle to a NIST SP 800-53 SHA-384 hash-chained [`AuditTrail`].
pub struct RtciGovAuditTrail {
    inner: AuditTrail,
}

/// Opaque handle to a DoD PKI / Federal Enterprise [`DodPkiVerifier`].
pub struct RtciGovPkiVerifier {
    inner: DodPkiVerifier,
    provider: Arc<dyn RTCCryptoProvider>,
}

fn provider() -> Arc<dyn RTCCryptoProvider> {
    Arc::new(AwsLcRsProvider::new())
}

fn json_ok<T: serde::Serialize>(val: T) -> *mut c_char {
    let body = serde_json::to_string(&json!({ "ok": val }))
        .unwrap_or_else(|e| format!("{{\"error\":{}}}", serde_json::json!(e.to_string())));
    to_c_string(body)
}

fn json_err(msg: impl Into<String>) -> *mut c_char {
    let body = json!({ "error": msg.into() }).to_string();
    to_c_string(body)
}

fn to_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new("{\"error\":\"interior NUL byte in response\"}")
            .expect("static CString")
            .into_raw(),
    }
}

unsafe fn read_cstr<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("null pointer for {name}"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| format!("invalid UTF-8 for {name}: {e}"))
}

fn parse_profile(s: &str) -> Result<FederalProfile, String> {
    match s {
        "cnsa-2.0-strict-pure-pqc" | "Cnsa20StrictPurePqc" => {
            Ok(FederalProfile::Cnsa20StrictPurePqc)
        }
        "cnsa-2.0-strict-hybrid" | "Cnsa20StrictHybrid" => Ok(FederalProfile::Cnsa20StrictHybrid),
        "cnsa-2.0-transitional" | "Cnsa20Transitional" => Ok(FederalProfile::Cnsa20Transitional),
        "fedramp-high-fips" | "FedRampHighFips" => Ok(FederalProfile::FedRampHighFips),
        other => Err(format!(
            "unknown FederalProfile '{other}' (expected cnsa-2.0-strict-pure-pqc, cnsa-2.0-strict-hybrid, cnsa-2.0-transitional, or fedramp-high-fips)"
        )),
    }
}

fn parse_eku(s: &str) -> Result<RequiredEku, String> {
    match s {
        "" | "any" | "Any" => Ok(RequiredEku::Any),
        "server-auth" | "server_auth" | "ServerAuth" => Ok(RequiredEku::ServerAuth),
        "client-auth" | "client_auth" | "ClientAuth" => Ok(RequiredEku::ClientAuth),
        "server-or-client-auth" | "server_or_client_auth" | "ServerOrClientAuth" => {
            Ok(RequiredEku::ServerOrClientAuth)
        }
        other => Err(format!(
            "unknown RequiredEku '{other}' (expected any, server-auth, client-auth, or server-or-client-auth)"
        )),
    }
}

fn run_json<F: FnOnce() -> Result<Value, String>>(f: F) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(val)) => json_ok(val),
        Ok(Err(err)) => json_err(err),
        Err(_) => json_err("panic across rtci-gov FFI boundary"),
    }
}

/// Returns a static NUL-terminated version string for `rtci-gov-ffi`. Do NOT free.
#[unsafe(no_mangle)]
pub extern "C" fn rtci_gov_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// Returns `1` if the underlying `rtci` crypto provider is running in FIPS 140-3 mode, else `0`.
#[unsafe(no_mangle)]
pub extern "C" fn rtci_gov_is_fips_mode() -> i32 {
    i32::from(rtci::crypto::providers::is_fips_mode())
}

/// Frees a UTF-8 C string previously returned by any `rtci_gov_*` function.
///
/// # Safety
/// `ptr` must be null or a pointer returned by an `rtci_gov_*` function that has not yet been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

/// Verifies runtime cryptographic posture for `profile`.
///
/// Returns a JSON string `{"ok": RuntimePosture}` or `{"error": "..."}`.
///
/// # Safety
/// `profile` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_verify_runtime_posture_json(
    profile: *const c_char,
    enforce_fips: i32,
) -> *mut c_char {
    run_json(|| {
        let profile_str = unsafe { read_cstr(profile, "profile") }?;
        let prof = parse_profile(profile_str)?;
        let prov = provider();
        let posture = prof
            .verify_runtime_posture(prov.as_ref(), enforce_fips != 0)
            .map_err(|e| e.to_string())?;
        serde_json::to_value(posture).map_err(|e| e.to_string())
    })
}

/// Exports a runtime CycloneDX 1.6 CBOM JSON document.
///
/// Returns a JSON string `{"ok": <cbom_json_object>}` or `{"error": "..."}`.
///
/// # Safety
/// All string arguments must be valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_export_cbom_json(
    profile: *const c_char,
    service_name: *const c_char,
    service_version: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let profile_str = unsafe { read_cstr(profile, "profile") }?;
        let service_str = unsafe { read_cstr(service_name, "service_name") }?;
        let version_str = unsafe { read_cstr(service_version, "service_version") }?;
        let prof = parse_profile(profile_str)?;
        let pretty =
            export_runtime_cbom(prof, service_str, version_str).map_err(|e| e.to_string())?;
        serde_json::from_str::<Value>(&pretty).map_err(|e| e.to_string())
    })
}

/// Creates a new NIST SP 800-53 SHA-384 hash-chained [`RtciGovAuditTrail`].
///
/// Returns null if `service` is null or invalid UTF-8. Free via [`rtci_gov_audit_trail_free`].
///
/// # Safety
/// `service` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_audit_trail_new(
    service: *const c_char,
) -> *mut RtciGovAuditTrail {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let service_str = unsafe { read_cstr(service, "service") }.ok()?;
        let trail = AuditTrail::new(service_str, provider());
        Some(Box::into_raw(Box::new(RtciGovAuditTrail { inner: trail })))
    }));
    res.ok().flatten().unwrap_or(std::ptr::null_mut())
}

/// Records a [`SecurityEventKind`] JSON event on `trail`.
///
/// Returns `{"ok": SecurityAuditEvent}` or `{"error": "..."}`.
///
/// # Safety
/// `trail` must be a valid pointer from [`rtci_gov_audit_trail_new`]; `event_json` must be valid
/// NUL-terminated UTF-8 JSON matching [`SecurityEventKind`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_audit_trail_record_json(
    trail: *mut RtciGovAuditTrail,
    timestamp_unix: i64,
    success: i32,
    event_json: *const c_char,
) -> *mut c_char {
    run_json(|| {
        if trail.is_null() {
            return Err("null audit trail handle".to_owned());
        }
        let raw = unsafe { read_cstr(event_json, "event_json") }?;
        let kind: SecurityEventKind =
            serde_json::from_str(raw).map_err(|e| format!("invalid event_json: {e}"))?;
        let handle = unsafe { &mut *trail };
        let entry = handle
            .inner
            .record(timestamp_unix, kind, success != 0)
            .map_err(|e| e.to_string())?;
        serde_json::to_value(entry).map_err(|e| e.to_string())
    })
}

/// Returns the current SHA-384 head digest of `trail` as `{"ok": "<96-hex>"}`.
///
/// # Safety
/// `trail` must be a valid pointer from [`rtci_gov_audit_trail_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_audit_trail_head_hash(
    trail: *const RtciGovAuditTrail,
) -> *mut c_char {
    run_json(|| {
        if trail.is_null() {
            return Err("null audit trail handle".to_owned());
        }
        let handle = unsafe { &*trail };
        Ok(Value::String(handle.inner.head_hash().to_owned()))
    })
}

/// Exports the full SHA-384 chained audit trail as NDJSON inside `{"ok": "<ndjson>"}`.
///
/// # Safety
/// `trail` must be a valid pointer from [`rtci_gov_audit_trail_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_audit_trail_export_ndjson(
    trail: *const RtciGovAuditTrail,
) -> *mut c_char {
    run_json(|| {
        if trail.is_null() {
            return Err("null audit trail handle".to_owned());
        }
        let handle = unsafe { &*trail };
        let ndjson = handle.inner.export_ndjson().map_err(|e| e.to_string())?;
        Ok(Value::String(ndjson))
    })
}

/// Verifies an exported NDJSON SHA-384 audit chain offline.
///
/// Returns `{"ok": <verified_entry_count>}` or `{"error": "..."}`.
///
/// # Safety
/// `ndjson` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_audit_trail_verify_ndjson(ndjson: *const c_char) -> *mut c_char {
    run_json(|| {
        let raw = unsafe { read_cstr(ndjson, "ndjson") }?;
        let prov = provider();
        let count =
            AuditTrail::verify_ndjson_chain(raw, prov.crypto()).map_err(|e| e.to_string())?;
        Ok(json!(count))
    })
}

/// Frees an [`RtciGovAuditTrail`] handle.
///
/// # Safety
/// `trail` must be null or a pointer returned by [`rtci_gov_audit_trail_new`] that has not yet
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_audit_trail_free(trail: *mut RtciGovAuditTrail) {
    if !trail.is_null() {
        unsafe {
            drop(Box::from_raw(trail));
        }
    }
}

/// Creates a new DoD PKI / Federal Enterprise [`RtciGovPkiVerifier`].
///
/// Free via [`rtci_gov_pki_verifier_free`].
///
/// # Safety
/// `required_eku` may be null (treated as `Any`) or a valid NUL-terminated UTF-8 C string
/// (`any`, `server-auth`, `client-auth`, `server-or-client-auth`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_pki_verifier_new(
    require_cnsa_2_0: i32,
    require_crl: i32,
    enforce_crl_freshness: i32,
    required_eku: *const c_char,
) -> *mut RtciGovPkiVerifier {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let eku = if required_eku.is_null() {
            RequiredEku::Any
        } else {
            let s = unsafe { read_cstr(required_eku, "required_eku") }.ok()?;
            parse_eku(s).ok()?
        };
        let verifier = DodPkiVerifier::new()
            .with_require_cnsa_2_0_algorithms(require_cnsa_2_0 != 0)
            .with_require_crl(require_crl != 0)
            .with_enforce_crl_freshness(enforce_crl_freshness != 0)
            .with_required_eku(eku);
        Some(Box::into_raw(Box::new(RtciGovPkiVerifier {
            inner: verifier,
            provider: provider(),
        })))
    }));
    res.ok().flatten().unwrap_or(std::ptr::null_mut())
}

/// Loads one or more PEM-encoded root CA trust anchors into `verifier`.
///
/// Returns `{"ok": <added_count>}` or `{"error": "..."}`.
///
/// # Safety
/// `verifier` must be valid; `pem` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_pki_verifier_add_trust_anchors_pem(
    verifier: *mut RtciGovPkiVerifier,
    pem: *const c_char,
) -> *mut c_char {
    run_json(|| {
        if verifier.is_null() {
            return Err("null pki verifier handle".to_owned());
        }
        let pem_str = unsafe { read_cstr(pem, "pem") }?;
        let handle = unsafe { &mut *verifier };
        let added = handle
            .inner
            .add_trust_anchors_pem(pem_str.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(json!(added))
    })
}

/// Loads one or more PEM-encoded intermediate CA certificates into `verifier`.
///
/// Returns `{"ok": <added_count>}` or `{"error": "..."}`.
///
/// # Safety
/// `verifier` must be valid; `pem` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_pki_verifier_add_intermediate_cas_pem(
    verifier: *mut RtciGovPkiVerifier,
    pem: *const c_char,
) -> *mut c_char {
    run_json(|| {
        if verifier.is_null() {
            return Err("null pki verifier handle".to_owned());
        }
        let pem_str = unsafe { read_cstr(pem, "pem") }?;
        let handle = unsafe { &mut *verifier };
        let added = handle
            .inner
            .add_intermediate_cas_pem(pem_str.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(json!(added))
    })
}

/// Loads one or more PEM-encoded signed X.509 CRLs into `verifier`.
///
/// Returns `{"ok": <added_count>}` or `{"error": "..."}`.
///
/// # Safety
/// `verifier` must be valid; `pem` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_pki_verifier_add_crl_pem(
    verifier: *mut RtciGovPkiVerifier,
    pem: *const c_char,
) -> *mut c_char {
    run_json(|| {
        if verifier.is_null() {
            return Err("null pki verifier handle".to_owned());
        }
        let pem_str = unsafe { read_cstr(pem, "pem") }?;
        let handle = unsafe { &mut *verifier };
        let added = handle
            .inner
            .add_crl_pem(pem_str.as_bytes(), handle.provider.crypto())
            .map_err(|e| e.to_string())?;
        Ok(json!(added))
    })
}

/// Verifies a PEM-encoded X.509 peer certificate chain (leaf first, optional intermediates after)
/// at `now_unix`.
///
/// Returns `{"ok": VerifiedPeerIdentity}` or `{"error": "..."}`.
///
/// # Safety
/// `verifier` must be valid; `chain_pem` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_pki_verifier_verify_chain_pem(
    verifier: *const RtciGovPkiVerifier,
    chain_pem: *const c_char,
    now_unix: i64,
) -> *mut c_char {
    run_json(|| {
        if verifier.is_null() {
            return Err("null pki verifier handle".to_owned());
        }
        let pem_str = unsafe { read_cstr(chain_pem, "chain_pem") }?;
        let mut der_blocks: Vec<Vec<u8>> = Vec::new();
        for item in x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes()) {
            let pem = item.map_err(|e| format!("invalid PEM: {e}"))?;
            if pem.label == "CERTIFICATE" {
                der_blocks.push(pem.contents);
            }
        }
        if der_blocks.is_empty() {
            return Err("no CERTIFICATE PEM blocks found".to_owned());
        }
        let slices: Vec<&[u8]> = der_blocks.iter().map(Vec::as_slice).collect();
        let handle = unsafe { &*verifier };
        let identity = handle
            .inner
            .verify_chain_der(&slices, now_unix, handle.provider.crypto())
            .map_err(|e| e.to_string())?;
        serde_json::to_value(identity).map_err(|e| e.to_string())
    })
}

/// Frees an [`RtciGovPkiVerifier`] handle.
///
/// # Safety
/// `verifier` must be null or a pointer returned by [`rtci_gov_pki_verifier_new`] that has not
/// yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_gov_pki_verifier_free(verifier: *mut RtciGovPkiVerifier) {
    if !verifier.is_null() {
        unsafe {
            drop(Box::from_raw(verifier));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take_json(ptr: *mut c_char) -> Value {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("utf8")
            .to_owned();
        unsafe { rtci_gov_string_free(ptr) };
        serde_json::from_str(&s).expect("valid json")
    }

    #[test]
    fn ffi_posture_cbom_and_audit_roundtrip() {
        let ver = unsafe { CStr::from_ptr(rtci_gov_version()) }
            .to_str()
            .unwrap();
        assert!(!ver.is_empty());

        let prof = CString::new("cnsa-2.0-strict-pure-pqc").unwrap();
        let posture = take_json(unsafe { rtci_gov_verify_runtime_posture_json(prof.as_ptr(), 0) });
        assert_eq!(posture["ok"]["profile"], "cnsa-2.0-strict-pure-pqc");

        let svc = CString::new("dodo-federal-app").unwrap();
        let sv = CString::new("1.0.0").unwrap();
        let cbom = take_json(unsafe {
            rtci_gov_export_cbom_json(prof.as_ptr(), svc.as_ptr(), sv.as_ptr())
        });
        assert_eq!(cbom["ok"]["bomFormat"], "CycloneDX");
        assert_eq!(cbom["ok"]["specVersion"], "1.6");

        let trail = unsafe { rtci_gov_audit_trail_new(svc.as_ptr()) };
        assert!(!trail.is_null());

        let ev = CString::new(
            json!({
                "event_type": "fips_post_check",
                "fips_mode": rtci_gov_is_fips_mode() != 0,
                "profile": "cnsa-2.0-strict-pure-pqc"
            })
            .to_string(),
        )
        .unwrap();
        let rec = take_json(unsafe {
            rtci_gov_audit_trail_record_json(trail, 1_798_600_000, 1, ev.as_ptr())
        });
        assert_eq!(rec["ok"]["sequence"], 1);

        let ndjson_val = take_json(unsafe { rtci_gov_audit_trail_export_ndjson(trail) });
        let ndjson = CString::new(ndjson_val["ok"].as_str().unwrap()).unwrap();
        let verified = take_json(unsafe { rtci_gov_audit_trail_verify_ndjson(ndjson.as_ptr()) });
        assert_eq!(verified["ok"], 1);

        unsafe { rtci_gov_audit_trail_free(trail) };
    }
}
