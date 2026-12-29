# Brainwires Commercial License — `rtci-gov`

**Copyright © 2026 Brainwires, Inc. All rights reserved.**

The `rtci-gov` software, documentation, and compliance templates are dual-licensed:

1. **Open Source License (`AGPL-3.0-only`):** Free to use, study, modify, and redistribute under the terms of the GNU Affero General Public License v3.0 ([LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)). If you deploy `rtci-gov` inside proprietary software, closed-source defense/aerospace/robotics firmware, or a network service without releasing your combined application source under AGPL-3.0, you require a Commercial License.
2. **Commercial Federal & Regulated Enterprise License:** Grants your organization a worldwide, non-exclusive, royalty-free right to embed, compile, modify, and distribute `rtci-gov` in proprietary products, classified/air-gapped systems, and commercial or government SaaS deployments with **zero AGPL-3.0 copyleft obligations**.

*(Note: The 31 core `rtci` crates — `rtci`, `rtci-dtls`, `rtci-crypto`, `rtci-srtp`, `rtci-turn`, `rtci-sfu`, `rtci-c`, etc. — are separately licensed under `MIT OR Apache-2.0` and require no commercial license.)*

---

## Standard Commercial Tiers (100% Async Procurement — Zero Sales Calls Required)

### 1. Federal Contractor & Regulated Enterprise — **$10,000 / company / year**
*Sized at the standard US federal micro-purchase threshold for streamlined P-Card / PO procurement.*

- **Unlimited deployments:** No per-seat, per-engineer, per-node, or per-endpoint royalties.
- **Full AGPL-3.0 copyleft waiver** for all internal and customer-delivered proprietary binaries, devices, and cloud services produced by the licensed legal entity.
- **Signed Compliance Artifacts:** Release-signed CycloneDX 1.5 SBOM, CycloneDX 1.6 CBOM, SLSA v1 provenance verification bundle, and Brainwires-signed CISA Secure Software Development Self-Attestation form (OMB M-22-18 / M-23-16).
- **Priority Security Advisories:** Advance CVE notifications and FIPS/CNSA maintenance updates via email (`security@rtci.dev`).
- **Async Invoice / PO / Credit Card:** Purchase online or submit a PO to `licensing@rtci.dev` — executed PDF license grant delivered within 1 business day.

### 2. Defense Prime / Multi-Program OEM — **$35,000 / year**
*For prime contractors deploying across multiple business units, subsidiaries, or classified enclaves.*

- Everything in the Federal Contractor tier, covering parent entity + wholly owned subsidiaries.
- **Air-Gapped / SCIF Offline Vendor Tarball:** Pre-verified, SHA-256-attested offline `cargo vendor` archive including `aws-lc-fips-sys` build sources for quarterly or release-aligned drops.
- **Custom ATO / STIG Questionnaire Support:** Async written responses to agency/program security questionnaires and FIPS boundary evidence requests.

### 3. Perpetual Source Buyout / Escrow — **Custom Quote**
- Perpetual non-revoking commercial license for long-lifecycle defense/aerospace/medical hardware programs (10–25 year sustainment horizons).

---

## How to License (Zero-Friction Async Flow)

1. Email **`licensing@rtci.dev`** with:
   - Legal entity name and billing address
   - Selected tier (`Federal Contractor $10k/yr` or `Defense Prime $35k/yr`)
   - Preferred payment method (Stripe invoice / ACH / Wire / Purchase Order)
2. Brainwires countersigns and returns the executed Commercial License Certificate + W-9 + CISA Self-Attestation PDF asynchronously.
3. No telemetry, no license-key phone-home, and no runtime DRM — `rtci-gov` builds and executes 100% offline in air-gapped environments.
