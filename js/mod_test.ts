import { loadRtciGov } from "./mod.ts";

function assert(cond: unknown, msg: string): void {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

Deno.test("rtci-gov FFI posture, CycloneDX 1.6 CBOM, SCIF ICE, and SHA-384 SIEM audit trail", () => {
  using gov = loadRtciGov();

  assert(gov.version().startsWith("0."), `unexpected version ${gov.version()}`);

  // Posture check (enforceFips: false for standard non-FIPS aws-lc-rs test builds)
  const posture = gov.verifyRuntimePosture("cnsa-2.0-strict-pure-pqc", {
    enforceFips: false,
  });
  assert(
    posture.profile === "cnsa-2.0-strict-pure-pqc",
    `expected cnsa-2.0-strict-pure-pqc, got ${posture.profile}`,
  );
  assert(
    posture.sframe_cipher_suite.includes("256"),
    `expected AES-256 SFrame suite, got ${posture.sframe_cipher_suite}`,
  );

  // Fail-closed FIPS enforcement rejects non-FIPS builds
  if (!gov.isFipsMode()) {
    let failedClosed = false;
    try {
      gov.verifyRuntimePosture("cnsa-2.0-strict-pure-pqc", {
        enforceFips: true,
      });
    } catch (e) {
      failedClosed = String(e).toLowerCase().includes("fips");
    }
    assert(failedClosed, "expected enforceFips: true to fail closed");
  }

  // Runtime CycloneDX 1.6 CBOM
  const cbom = gov.exportRuntimeCbom(
    "cnsa-2.0-strict-pure-pqc",
    "dodo-federal-service",
    "1.0.0",
  );
  assert(cbom.bomFormat === "CycloneDX", "expected CycloneDX CBOM");
  assert(cbom.specVersion === "1.6", "expected CycloneDX 1.6");

  // Tamper-evident NIST SP 800-53 SHA-384 SIEM audit trail
  using trail = gov.createAuditTrail("dodo-federal-service");
  const e1 = trail.record(
    {
      event_type: "fips_post_check",
      fips_mode: gov.isFipsMode(),
      profile: "cnsa-2.0-strict-pure-pqc",
    },
    { timestampUnix: 1_798_600_000, success: true },
  );
  assert(e1.sequence === 1, "expected seq 1");
  assert(e1.entry_hash.length === 96, "expected 96-char SHA-384 hex digest");

  const e2 = trail.record(
    {
      event_type: "handshake_completed",
      peer_id: "CN=drone-01.dod.mil",
      tls_version: "DTLS 1.3",
      tls_group: "MLKEM1024",
      cipher_suite: "TLS_AES_256_GCM_SHA384",
    },
    { timestampUnix: 1_798_600_005, success: true },
  );
  assert(e2.prev_hash === e1.entry_hash, "expected hash chaining");
  assert(trail.headHash() === e2.entry_hash, "expected headHash to match e2");

  const ndjson = trail.exportNdjson();
  const verifiedCount = gov.verifyAuditNdjson(ndjson);
  assert(
    verifiedCount === 2,
    `expected 2 verified records, got ${verifiedCount}`,
  );

  // Tampering with any field must fail offline verification
  const tampered = ndjson.replace("drone-01.dod.mil", "rogue-99.dod.mil");
  let tamperedRejected = false;
  try {
    gov.verifyAuditNdjson(tampered);
  } catch {
    tamperedRejected = true;
  }
  assert(tamperedRejected, "tampered audit chain must be rejected");

  // SCIF relay-only ICE validation
  const scifCfg = gov.createScifIceConfig([
    { urls: "turns:turn-scif.internal:5349" },
  ]);
  assert(scifCfg.iceTransportPolicy === "relay", "expected relay policy");

  let plaintextRejected = false;
  try {
    gov.createScifIceConfig([{ urls: "stun:stun.example.com:3478" }]);
  } catch {
    plaintextRejected = true;
  }
  assert(plaintextRejected, "plaintext stun: must be rejected in SCIF mode");

  // PKI verifier lifecycle (rejects invalid PEM cleanly without panicking)
  using pki = gov.createPkiVerifier({
    requireCnsa20: true,
    requireCrl: false,
    requiredEku: "server-or-client-auth",
  });
  let badPemRejected = false;
  try {
    pki.addTrustAnchorsPem("not a pem");
  } catch {
    badPemRejected = true;
  }
  assert(badPemRejected, "invalid trust anchor PEM must error cleanly");

  // When running under Dodo or Denext (which provide globalThis.RTCPeerConnection),
  // verify the 1-call createFederalPeerConnection() opt-in end-to-end.
  if (
    typeof (globalThis as Record<string, unknown>).RTCPeerConnection ===
      "function"
  ) {
    const session = gov.createFederalPeerConnection({
      profile: "cnsa-2.0-strict-pure-pqc",
      serviceName: "dodo-federal-e2e",
      enforceFips: false,
      scifRelayOnly: true,
      rtcConfiguration: {
        iceServers: [
          {
            urls: "turns:turn-scif.internal:5349",
            username: "enclave-user",
            credential: "enclave-secret",
          },
        ],
      },
      pkiVerifier: pki,
    });
    try {
      assert(
        session.posture.profile === "cnsa-2.0-strict-pure-pqc",
        "posture set",
      );
      const count = gov.verifyAuditNdjson(session.auditTrail.exportNdjson());
      assert(
        count === 1,
        `expected 1 fips_post_check audit entry, got ${count}`,
      );
    } finally {
      session.pc.close();
      session.auditTrail.close();
    }
  }
});
