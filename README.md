# `rtci-gov` — Federal, Defense & Regulated Compliance Pack for `rtci`

**Turnkey NSA CNSA 2.0, FIPS 140-3, DoD PKI CRL/OCSP, NIST SP 800-53 SHA-384 SIEM audit logging, and runtime CycloneDX 1.6 CBOM automation for US government contractors, defense primes, robotics/UAS teams, and regulated enterprises.**

> **Core `rtci` remains 100% permissive open-source (`MIT OR Apache-2.0`) forever.**
> `rtci-gov` is an optional, standalone compliance layer dual-licensed under **AGPL-3.0-only** (free for open-source projects) or a flat-rate **Brainwires Commercial Federal License** ($10,000/company/year — zero per-seat fees, zero per-device royalties, micro-purchase friendly). See [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md).

---

## Architecture & Enforcement Flow

```mermaid
flowchart LR
  subgraph Caller["Defense / Federal / GovTech Application"]
    APP["UAS · Robotics · Telehealth · Tactical KVM"]
  end

  subgraph Gov["rtci-gov v0.2.0 (#![forbid(unsafe_code)] · AGPL-3.0 OR Commercial)"]
    PROF["FederalProfile\nCnsa20StrictPurePqc / Hybrid\nFedRAMP High · SCIF Relay-Only"]
    PKI["DodPkiVerifier\nMulti-Tier DoD Root→Inter→Leaf\nRFC 5280 · SPKI · CRL · OCSP"]
    AUD["AuditTrail (NIST SP 800-53)\nSHA-384 Hash-Chained NDJSON\nRestart-Resumable Chain"]
    CBOM["Runtime CBOM Exporter\nCycloneDX 1.6 JSON"]
  end

  subgraph Core["rtci v1.7.1 (MIT OR Apache-2.0) + aws-lc-fips-sys"]
    RTCI["rtci + rtci-dtls\nPure ML-KEM-1024 (0x0202)\nML-DSA-87 (0x0906) · FIPS Guard"]
    TURN["rtci-turn\nturns: TLS 1.3 · DoD mTLS + CRL\nRFC 8489 SHA-256-Only Auth"]
    SF["rtci-sframe\nAES-256-GCM-SHA512-128 E2EE"]
  end

  APP --> PROF & PKI & AUD & CBOM
  PROF --> RTCI & TURN & SF
  PKI --> RTCI & TURN
  RTCI -.->|Handshake + Binding| AUD
```

---

## What `rtci-gov` Provides

| Capability | Module | Standards Covered |
| --- | --- | --- |
| **1-Call Federal Profiles** | `rtci_gov::profile::FederalProfile` | `Cnsa20StrictPurePqc` (ML-KEM-1024 `0x0202` + ML-DSA-87 `0x0906`), `Cnsa20StrictHybrid`, `Cnsa20Transitional`, `FedRampHighFips` — configures `rtci`, `rtci-turn` server/client (SHA-256-only), SCIF `Relay`-only ICE, and `rtci-sframe` with fail-closed FIPS 140-3 |
| **DoD PKI Multi-Tier Chain + CRL/OCSP Verifier** | `rtci_gov::pki::DodPkiVerifier` | Multi-tier Root → Intermediate → Leaf chain walking, RFC 5280 `BasicConstraints`/`pathLenConstraint`/`KeyUsage`/`ExtendedKeyUsage`, CNSA 2.0 signature + SPKI enforcement, signed CRL freshness, fail-closed OCSP, and 1-call `into_dtls_verify_callback` |
| **Tamper-Evident NIST SP 800-53 SIEM Audit Trail** | `rtci_gov::audit::AuditTrail` | SHA-384 hash-chained NDJSON (`AU-2` / `AU-3` / `AU-9`) with RFC 9266 DTLS channel binding digests, `resume_from_chain()` across restarts, and offline `verify_ndjson_chain()` |
| **Runtime CycloneDX 1.6 CBOM Exporter** | `rtci_gov::cbom::export_runtime_cbom` | Generates valid CycloneDX 1.6 Cryptographic Bill of Materials JSON reflecting the live binary's `FederalProfile`, FIPS 140-3 status, and active OIDs |
| **ATO / Procurement Documentation Pack** | `docs/` | [CISA Self-Attestation Template](docs/CISA_SELF_ATTESTATION_TEMPLATE.md), [NIST SP 800-53 Rev. 5 Mapping](docs/NIST_800_53_CONTROL_MAPPING.md), [Air-Gapped SCIF Build Runbook](docs/AIRGAPPED_SCIF_BUILD.md) |

---

## Quick Start

```rust
use std::sync::Arc;
use rtci::crypto::providers::AwsLcRsProvider;
use rtci_gov::audit::{AuditTrail, SecurityEventKind};
use rtci_gov::cbom::export_runtime_cbom;
use rtci_gov::profile::FederalProfile;

let provider = Arc::new(AwsLcRsProvider::new());
let profile = FederalProfile::Cnsa20StrictPurePqc;

// 1. Build a fail-closed SettingEngine (FIPS 140-3 + pure ML-KEM-1024 + ML-DSA-87 + AES-256-GCM)
let settings = profile.build_setting_engine(provider.clone())?;

// 2. Emit SHA-384 hash-chained NIST SP 800-53 SIEM audit entries
let mut audit = AuditTrail::new("uas-video-relay", provider.clone());
let entry = audit.record(
    1_798_761_600,
    SecurityEventKind::FipsPostCheck {
        fips_mode: rtci::crypto::providers::is_fips_mode(),
        profile: profile.as_str().to_owned(),
    },
    true,
)?;
println!("{}", entry.to_ndjson()?);

// 3. Export a live CycloneDX 1.6 CBOM for ATO / continuous monitoring
let cbom_json = export_runtime_cbom(profile, "uas-video-relay", "1.0.0")?;
```

## Dodo, Denext & Deno Opt-In (`rtci-gov-ffi` + `js/`)

Applications running on stock MIT **Dodo**, **Denext**, or **Deno** can opt into `rtci-gov`
without modifying or forking the runtime binary using the native C ABI shared library
(`crates/rtci-gov-ffi`) and zero-dependency TypeScript wrapper (`js/mod.ts` via `Deno.dlopen`):

```bash
cargo build --release -p rtci-gov-ffi --no-default-features --features crypto-aws-lc-fips
```

```ts
import { loadRtciGov } from "./rtci-gov/js/mod.ts";

using gov = loadRtciGov();
const session = gov.createFederalPeerConnection({
  profile: "cnsa-2.0-strict-pure-pqc",
  serviceName: "tactical-comms",
  enforceFips: true,
  scifRelayOnly: true,
  rtcConfiguration: {
    iceServers: [{ urls: "turns:turn.enclave.mil:5349", username: "u", credential: "p" }],
  },
});
```

See [js/README.md](js/README.md) and [crates/rtci-gov-ffi/include/rtci_gov.h](crates/rtci-gov-ffi/include/rtci_gov.h) for full TypeScript and C/C++ integration details.

---

## Licensing

- **Open Source:** GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE-AGPL-3.0](LICENSE-AGPL-3.0).
- **Commercial Federal / Enterprise License:** Proprietary deployment without AGPL-3.0 source-disclosure obligations — **$10,000 / company / year** (unlimited products, engineers, seats, and deployed endpoints):
  - [**Buy Federal Contractor License ($10,000 / 1-yr — ACH or Card) →**](https://buy.stripe.com/00w14obfI5X2dbVf4VcQU03)
  - [**Buy Defense Prime / Multi-Program OEM License ($35,000 / 1-yr — ACH or Card) →**](https://buy.stripe.com/7sYbJ25Vo5X27RBe0RcQU02)
  - For Purchase Orders, ACH/Wire, or perpetual buyouts: see [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md) or email `josh@brainwires.net`.

---

*Copyright © 2026 Brainwires, Inc. All rights reserved.*
