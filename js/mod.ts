/**
 * `@rtci/gov` — Opt-in Federal, Defense & Regulated Compliance Pack for Dodo, Denext, and Deno.
 *
 * Loads the native `librtci_gov_ffi.{so,dylib,dll}` shared library via `Deno.dlopen` without
 * modifying or tainting the permissive MIT Dodo / Denext runtime binary.
 *
 * Dual-licensed under `AGPL-3.0-only` or the Brainwires Commercial Federal License
 * (`../COMMERCIAL_LICENSE.md`).
 */

export type FederalProfile =
  | "cnsa-2.0-strict-pure-pqc"
  | "cnsa-2.0-strict-hybrid"
  | "cnsa-2.0-transitional"
  | "fedramp-high-fips";

export type RequiredEku =
  | "any"
  | "server-auth"
  | "client-auth"
  | "server-or-client-auth";

export interface RuntimePosture {
  profile: string;
  provider_name: string;
  fips_mode_active: boolean;
  fips_required: boolean;
  key_exchange: string;
  allowed_signatures: string[];
  dtls_cipher_suites: string[];
  srtp_profiles: string[];
  sframe_cipher_suite: string;
}

export interface SecurityAuditEvent {
  sequence: number;
  timestamp_unix: number;
  service: string;
  success: boolean;
  event: SecurityEventKind;
  prev_hash: string;
  entry_hash: string;
}

export type SecurityEventKind =
  | { event_type: "fips_post_check"; fips_mode: boolean; profile: string }
  | {
    event_type: "handshake_completed";
    peer_id: string;
    tls_version: string;
    tls_group: string;
    cipher_suite: string;
    channel_binding_sha384?: string | null;
  }
  | { event_type: "handshake_rejected"; peer_id: string; reason: string }
  | {
    event_type: "pki_verification_succeeded";
    subject_dn: string;
    issuer_dn: string;
    serial_hex: string;
  }
  | {
    event_type: "pki_verification_failed";
    subject_dn: string;
    reason: string;
  }
  | {
    event_type: "turn_auth_rejected";
    client_addr: string;
    reason: string;
  }
  | { event_type: "cbom_exported"; profile: string; cbom_sha384: string };

export interface VerifiedPeerIdentity {
  subject_dn: string;
  common_name: string | null;
  issuer_dn: string;
  serial_hex: string;
  signature_algorithm_oid: string;
  san_dns: string[];
  san_uris: string[];
  not_after_unix: number;
  chain_depth: number;
}

export interface PkiVerifierOptions {
  requireCnsa20?: boolean;
  requireCrl?: boolean;
  enforceCrlFreshness?: boolean;
  requiredEku?: RequiredEku;
}

export interface RtcIceServerLike {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface RtcConfigurationLike {
  iceServers?: RtcIceServerLike[];
  iceTransportPolicy?: "all" | "relay";
  [key: string]: unknown;
}

export interface RtcPeerConnectionLike {
  close(): void;
  [key: string]: unknown;
}

export interface FederalPeerConnectionOptions {
  profile: FederalProfile;
  serviceName: string;
  /** Default `true` (fail-closed FIPS 140-3). Set `false` only in non-FIPS dev/CI builds. */
  enforceFips?: boolean;
  /** Enforce SCIF `iceTransportPolicy: "relay"` and allow only `turns:` / `stuns:` ICE servers. */
  scifRelayOnly?: boolean;
  rtcConfiguration?: RtcConfigurationLike;
  auditTrail?: AuditTrail;
  pkiVerifier?: DodPkiVerifier;
}

export interface FederalPeerConnectionSession<
  TPc extends RtcPeerConnectionLike = RtcPeerConnectionLike,
> {
  pc: TPc;
  posture: RuntimePosture;
  auditTrail: AuditTrail;
  /** Verifies a remote peer's PEM X.509 chain and logs the outcome to the SHA-384 audit trail. */
  verifyPeerChainPem(
    chainPem: string,
    nowUnix?: number,
  ): VerifiedPeerIdentity;
}

const FFI_SYMBOLS = {
  rtci_gov_version: { parameters: [], result: "pointer" },
  rtci_gov_is_fips_mode: { parameters: [], result: "i32" },
  rtci_gov_string_free: { parameters: ["pointer"], result: "void" },
  rtci_gov_verify_runtime_posture_json: {
    parameters: ["buffer", "i32"],
    result: "pointer",
  },
  rtci_gov_export_cbom_json: {
    parameters: ["buffer", "buffer", "buffer"],
    result: "pointer",
  },
  rtci_gov_audit_trail_new: { parameters: ["buffer"], result: "pointer" },
  rtci_gov_audit_trail_record_json: {
    parameters: ["pointer", "i64", "i32", "buffer"],
    result: "pointer",
  },
  rtci_gov_audit_trail_head_hash: {
    parameters: ["pointer"],
    result: "pointer",
  },
  rtci_gov_audit_trail_export_ndjson: {
    parameters: ["pointer"],
    result: "pointer",
  },
  rtci_gov_audit_trail_verify_ndjson: {
    parameters: ["buffer"],
    result: "pointer",
  },
  rtci_gov_audit_trail_free: { parameters: ["pointer"], result: "void" },
  rtci_gov_pki_verifier_new: {
    parameters: ["i32", "i32", "i32", "buffer"],
    result: "pointer",
  },
  rtci_gov_pki_verifier_add_trust_anchors_pem: {
    parameters: ["pointer", "buffer"],
    result: "pointer",
  },
  rtci_gov_pki_verifier_add_intermediate_cas_pem: {
    parameters: ["pointer", "buffer"],
    result: "pointer",
  },
  rtci_gov_pki_verifier_add_crl_pem: {
    parameters: ["pointer", "buffer"],
    result: "pointer",
  },
  rtci_gov_pki_verifier_verify_chain_pem: {
    parameters: ["pointer", "buffer", "i64"],
    result: "pointer",
  },
  rtci_gov_pki_verifier_free: { parameters: ["pointer"], result: "void" },
} as const;

type NativeLib = Deno.DynamicLibrary<typeof FFI_SYMBOLS>;

const encoder = new TextEncoder();

function cstr(s: string): Uint8Array<ArrayBuffer> {
  const bytes = encoder.encode(s);
  const buf = new Uint8Array(bytes.length + 1);
  buf.set(bytes, 0);
  buf[bytes.length] = 0;
  return buf;
}

function defaultLibFilename(): string {
  switch (Deno.build.os) {
    case "darwin":
      return "librtci_gov_ffi.dylib";
    case "windows":
      return "rtci_gov_ffi.dll";
    default:
      return "librtci_gov_ffi.so";
  }
}

function resolveLibraryPath(explicitPath?: string): string {
  if (explicitPath) return explicitPath;
  const fromEnv = Deno.env.get("RTCI_GOV_LIB_PATH");
  if (fromEnv) return fromEnv;

  const filename = defaultLibFilename();
  const baseUrl = new URL("../target/", import.meta.url);
  for (const profile of ["release", "debug"]) {
    const candidate = new URL(`${profile}/${filename}`, baseUrl);
    if (candidate.protocol === "file:") {
      const fsPath = decodeURIComponent(candidate.pathname);
      try {
        Deno.statSync(fsPath);
        return fsPath;
      } catch {
        // try next candidate
      }
    }
  }
  return filename;
}

function readEnvelope<T>(
  lib: NativeLib,
  ptr: Deno.PointerValue,
): T {
  if (ptr === null) {
    throw new Error("rtci-gov FFI returned null pointer");
  }
  try {
    const text = new Deno.UnsafePointerView(ptr).getCString();
    const parsed = JSON.parse(text) as { ok?: T; error?: string };
    if (typeof parsed.error === "string") {
      throw new Error(parsed.error);
    }
    return parsed.ok as T;
  } finally {
    lib.symbols.rtci_gov_string_free(ptr);
  }
}

/** Tamper-evident NIST SP 800-53 SHA-384 hash-chained SIEM audit trail. */
export class AuditTrail implements Disposable {
  #lib: NativeLib;
  #ptr: Deno.PointerValue;

  constructor(lib: NativeLib, service: string) {
    this.#lib = lib;
    const ptr = lib.symbols.rtci_gov_audit_trail_new(cstr(service));
    if (ptr === null) {
      throw new Error(`failed to create AuditTrail for service '${service}'`);
    }
    this.#ptr = ptr;
  }

  #requirePtr(): Deno.PointerValue {
    if (this.#ptr === null) {
      throw new Error("AuditTrail has already been closed");
    }
    return this.#ptr;
  }

  record(
    event: SecurityEventKind,
    options?: { timestampUnix?: number; success?: boolean },
  ): SecurityAuditEvent {
    const ts = BigInt(
      Math.trunc(options?.timestampUnix ?? Math.floor(Date.now() / 1000)),
    );
    const ok = (options?.success ?? true) ? 1 : 0;
    const ptr = this.#lib.symbols.rtci_gov_audit_trail_record_json(
      this.#requirePtr(),
      ts,
      ok,
      cstr(JSON.stringify(event)),
    );
    return readEnvelope<SecurityAuditEvent>(this.#lib, ptr);
  }

  headHash(): string {
    const ptr = this.#lib.symbols.rtci_gov_audit_trail_head_hash(
      this.#requirePtr(),
    );
    return readEnvelope<string>(this.#lib, ptr);
  }

  exportNdjson(): string {
    const ptr = this.#lib.symbols.rtci_gov_audit_trail_export_ndjson(
      this.#requirePtr(),
    );
    return readEnvelope<string>(this.#lib, ptr);
  }

  close(): void {
    if (this.#ptr !== null) {
      this.#lib.symbols.rtci_gov_audit_trail_free(this.#ptr);
      this.#ptr = null;
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

/** DoD PKI / Federal Enterprise X.509 multi-tier chain + CRL verifier. */
export class DodPkiVerifier implements Disposable {
  #lib: NativeLib;
  #ptr: Deno.PointerValue;

  constructor(lib: NativeLib, options: PkiVerifierOptions = {}) {
    this.#lib = lib;
    const ptr = lib.symbols.rtci_gov_pki_verifier_new(
      (options.requireCnsa20 ?? true) ? 1 : 0,
      (options.requireCrl ?? false) ? 1 : 0,
      (options.enforceCrlFreshness ?? true) ? 1 : 0,
      cstr(options.requiredEku ?? "any"),
    );
    if (ptr === null) {
      throw new Error("failed to create DodPkiVerifier");
    }
    this.#ptr = ptr;
  }

  #requirePtr(): Deno.PointerValue {
    if (this.#ptr === null) {
      throw new Error("DodPkiVerifier has already been closed");
    }
    return this.#ptr;
  }

  addTrustAnchorsPem(pem: string): number {
    const ptr = this.#lib.symbols.rtci_gov_pki_verifier_add_trust_anchors_pem(
      this.#requirePtr(),
      cstr(pem),
    );
    return readEnvelope<number>(this.#lib, ptr);
  }

  addIntermediateCasPem(pem: string): number {
    const ptr = this.#lib.symbols
      .rtci_gov_pki_verifier_add_intermediate_cas_pem(
        this.#requirePtr(),
        cstr(pem),
      );
    return readEnvelope<number>(this.#lib, ptr);
  }

  addCrlPem(pem: string): number {
    const ptr = this.#lib.symbols.rtci_gov_pki_verifier_add_crl_pem(
      this.#requirePtr(),
      cstr(pem),
    );
    return readEnvelope<number>(this.#lib, ptr);
  }

  verifyChainPem(
    chainPem: string,
    nowUnix = Math.floor(Date.now() / 1000),
  ): VerifiedPeerIdentity {
    const ptr = this.#lib.symbols.rtci_gov_pki_verifier_verify_chain_pem(
      this.#requirePtr(),
      cstr(chainPem),
      BigInt(Math.trunc(nowUnix)),
    );
    return readEnvelope<VerifiedPeerIdentity>(this.#lib, ptr);
  }

  close(): void {
    if (this.#ptr !== null) {
      this.#lib.symbols.rtci_gov_pki_verifier_free(this.#ptr);
      this.#ptr = null;
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

/** Loaded handle to the native `rtci-gov` compliance pack. */
export class RtciGov implements Disposable {
  #lib: NativeLib;
  #closed = false;

  constructor(libPath?: string) {
    this.#lib = Deno.dlopen(resolveLibraryPath(libPath), FFI_SYMBOLS);
  }

  version(): string {
    const ptr = this.#lib.symbols.rtci_gov_version();
    if (ptr === null) throw new Error("rtci_gov_version returned null");
    return new Deno.UnsafePointerView(ptr).getCString();
  }

  isFipsMode(): boolean {
    return this.#lib.symbols.rtci_gov_is_fips_mode() !== 0;
  }

  verifyRuntimePosture(
    profile: FederalProfile,
    options?: { enforceFips?: boolean },
  ): RuntimePosture {
    const enforce = (options?.enforceFips ?? true) ? 1 : 0;
    const ptr = this.#lib.symbols.rtci_gov_verify_runtime_posture_json(
      cstr(profile),
      enforce,
    );
    return readEnvelope<RuntimePosture>(this.#lib, ptr);
  }

  exportRuntimeCbom(
    profile: FederalProfile,
    serviceName: string,
    serviceVersion: string,
  ): Record<string, unknown> {
    const ptr = this.#lib.symbols.rtci_gov_export_cbom_json(
      cstr(profile),
      cstr(serviceName),
      cstr(serviceVersion),
    );
    return readEnvelope<Record<string, unknown>>(this.#lib, ptr);
  }

  createAuditTrail(service: string): AuditTrail {
    return new AuditTrail(this.#lib, service);
  }

  verifyAuditNdjson(ndjson: string): number {
    const ptr = this.#lib.symbols.rtci_gov_audit_trail_verify_ndjson(
      cstr(ndjson),
    );
    return readEnvelope<number>(this.#lib, ptr);
  }

  createPkiVerifier(options?: PkiVerifierOptions): DodPkiVerifier {
    return new DodPkiVerifier(this.#lib, options);
  }

  /**
   * Builds a SCIF / air-gapped relay-only `RTCConfiguration`: forces
   * `iceTransportPolicy: "relay"` and rejects plaintext `stun:` / `turn:` URLs.
   */
  createScifIceConfig(iceServers: RtcIceServerLike[]): RtcConfigurationLike {
    for (const server of iceServers) {
      const urls = Array.isArray(server.urls) ? server.urls : [server.urls];
      for (const u of urls) {
        if (!u.startsWith("turns:") && !u.startsWith("stuns:")) {
          throw new Error(
            `SCIF relay-only mode requires turns:/stuns: ICE servers, got '${u}'`,
          );
        }
      }
    }
    return {
      iceServers,
      iceTransportPolicy: "relay",
    };
  }

  /**
   * One-call opt-in for Dodo / Denext WebRTC apps: verifies runtime posture, logs a
   * NIST SP 800-53 SHA-384 `fips_post_check` event, optionally enforces SCIF relay-only
   * ICE configuration, and returns a live `RTCPeerConnection` paired with the audit trail
   * and peer DoD PKI verifier helper.
   */
  createFederalPeerConnection<
    TPc extends RtcPeerConnectionLike = RtcPeerConnectionLike,
  >(
    options: FederalPeerConnectionOptions,
  ): FederalPeerConnectionSession<TPc> {
    const enforceFips = options.enforceFips ?? true;
    const posture = this.verifyRuntimePosture(options.profile, { enforceFips });
    const auditTrail = options.auditTrail ??
      this.createAuditTrail(options.serviceName);
    auditTrail.record({
      event_type: "fips_post_check",
      fips_mode: posture.fips_mode_active,
      profile: posture.profile,
    });

    let cfg: RtcConfigurationLike = { ...(options.rtcConfiguration ?? {}) };
    if (options.scifRelayOnly) {
      const scif = this.createScifIceConfig(cfg.iceServers ?? []);
      cfg = { ...cfg, ...scif };
    }

    const ctor = (globalThis as unknown as {
      RTCPeerConnection?: new (config?: RtcConfigurationLike) => TPc;
    }).RTCPeerConnection;
    if (typeof ctor !== "function") {
      throw new Error(
        "globalThis.RTCPeerConnection is not available in this runtime (run under Dodo or Denext)",
      );
    }
    const pc = new ctor(cfg);
    const pki = options.pkiVerifier;

    return {
      pc,
      posture,
      auditTrail,
      verifyPeerChainPem(
        chainPem: string,
        nowUnix = Math.floor(Date.now() / 1000),
      ): VerifiedPeerIdentity {
        if (!pki) {
          throw new Error(
            "no pkiVerifier was passed to createFederalPeerConnection",
          );
        }
        try {
          const id = pki.verifyChainPem(chainPem, nowUnix);
          auditTrail.record(
            {
              event_type: "pki_verification_succeeded",
              subject_dn: id.subject_dn,
              issuer_dn: id.issuer_dn,
              serial_hex: id.serial_hex,
            },
            { timestampUnix: nowUnix, success: true },
          );
          return id;
        } catch (err) {
          auditTrail.record(
            {
              event_type: "pki_verification_failed",
              subject_dn: "<unverified>",
              reason: err instanceof Error ? err.message : String(err),
            },
            { timestampUnix: nowUnix, success: false },
          );
          throw err;
        }
      },
    };
  }

  close(): void {
    if (!this.#closed) {
      this.#lib.close();
      this.#closed = true;
    }
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

/** Loads the native `rtci-gov` compliance library via `Deno.dlopen`. */
export function loadRtciGov(libPath?: string): RtciGov {
  return new RtciGov(libPath);
}
