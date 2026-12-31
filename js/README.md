# `@rtci/gov` — Opt-In Federal Compliance Pack for Dodo, Denext & Deno

Drop-in TypeScript wrapper around `librtci_gov_ffi` (`Deno.dlopen`) so
applications running on stock MIT **Dodo**, **Denext**, or **Deno** can opt into
NSA CNSA 2.0 posture verification, fail-closed FIPS 140-3 checks, DoD PKI
multi-tier X.509 + CRL verification, NIST SP 800-53 SHA-384 hash-chained SIEM
audit trails, SCIF relay-only ICE enforcement, and runtime CycloneDX 1.6 CBOM
generation — **with zero changes to the Dodo/Denext runtime binary**.

## Quick Start

1. Build the native library (add
   `--no-default-features --features crypto-aws-lc-fips` for CMVP-validated FIPS
   140-3 mode):

```bash
cargo build --release -p rtci-gov-ffi
# Or with FIPS 140-3:
cargo build --release -p rtci-gov-ffi --no-default-features --features crypto-aws-lc-fips
```

2. Import from your Dodo / Denext / Deno app (set `RTCI_GOV_LIB_PATH` if the
   shared library is installed in a system path):

```ts
import { loadRtciGov } from "./rtci-gov/js/mod.ts";

using gov = loadRtciGov();

// Export live CycloneDX 1.6 CBOM for CISA / ConMon
const cbom = gov.exportRuntimeCbom(
  "cnsa-2.0-strict-pure-pqc",
  "my-app",
  "1.0.0",
);

// Verify DoD PKI chains + CRLs
using pki = gov.createPkiVerifier({
  requireCnsa20: true,
  requireCrl: true,
  requiredEku: "client-auth",
});
pki.addTrustAnchorsPem(await Deno.readTextFile("/etc/dod-pki/dod-roots.pem"));
pki.addCrlPem(await Deno.readTextFile("/etc/dod-pki/dod-ca.crl.pem"));

// One-call Federal RTCPeerConnection session (fail-closed FIPS + SCIF relay-only + SIEM trail)
const session = gov.createFederalPeerConnection({
  profile: "cnsa-2.0-strict-pure-pqc",
  serviceName: "tactical-comms",
  enforceFips: true,
  scifRelayOnly: true,
  pkiVerifier: pki,
  rtcConfiguration: {
    iceServers: [
      {
        urls: "turns:turn.enclave.mil:5349",
        username: "enclave-user",
        credential: "enclave-secret",
      },
    ],
  },
});

// Verify peer cert chain and automatically record result in the SHA-384 SIEM trail
const identity = session.verifyPeerChainPem(remotePeerChainPem);
console.log("Verified peer:", identity.subject_dn);
console.log("SIEM NDJSON:\n", session.auditTrail.exportNdjson());
```

## Licensing

`rtci-gov`, `rtci-gov-ffi`, and `@rtci/gov` are dual-licensed under
`AGPL-3.0-only` (open source) or the Brainwires Commercial Federal License
(`../COMMERCIAL_LICENSE.md`). They are intentionally kept out of Dodo core
(which remains pure `MIT`) and off JSR.
