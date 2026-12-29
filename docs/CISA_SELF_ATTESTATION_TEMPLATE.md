# CISA Secure Software Development Attestation Form — Pre-Mapped Evidence (`rtci` + `rtci-gov`)

*Aligned with OMB M-22-18, OMB M-23-16, NIST SP 800-218 (SSDF v1.1), and CISA Common Form (March 2024+).*

> **Usage:** Under a Brainwires Commercial Federal License (`COMMERCIAL_LICENSE.md`), Brainwires
> provides a countersigned PDF version of the official CISA Common Form referencing the exact
> release tag, SHA-256 digests, and SLSA v1 provenance attestation for your procurement file.

---

## Section III — Attestation Requirements Mapping

| CISA Form Requirement | SSDF Practice | `rtci` + `rtci-gov` Technical Evidence |
| --- | --- | --- |
| **1. Secure Development Environment** (separate dev/build, MFA, least privilege, logging, endpoint protection) | `PO.5.1`, `PO.5.2`, `PS.1.1` | Isolated GitHub Actions + hardened self-hosted build runners; hardware-key/MFA-protected `rtci-dev` org & crates.io publish tokens; branch protection on `master`/`main`; zero secrets in git history |
| **2. Trusted Source Code & Dependencies** (provenance, vulnerability scanning, SBOM/CBOM) | `PW.4.1`, `PW.4.4`, `PS.3.1` | Every release ships OIDC-signed **SLSA v1 build provenance**, **CycloneDX 1.5 SBOM** (`rtci-sbom.cdx.json`), **CycloneDX 1.6 CBOM** (`rtci-cbom.cdx.json`), and `SHA256SUMS`; CI enforces `cargo-deny` (licenses/bans/advisories) and `cargo-audit` |
| **3. Secure Coding & Memory Safety** (eliminate memory corruption classes, review, static analysis) | `PW.5`, `PW.6`, `PW.7`, `PW.8` | Core workspace crates enforce `#![forbid(unsafe_code)]`; explicit `docs/memory-safety.md` `unsafe` inventory verified by `scripts/check-unsafe.py`; `clippy -D warnings`, Miri, ASan/UBSan, 193 Lean 4 formal proofs (`0 sorry`), 184 fuzz targets, 52 historical WebRTC CVE regression tests |
| **4. Vulnerability Disclosure & Remediation** (known-CVE triage, timely patching) | `RV.1.1`, `RV.1.2`, `RV.2` | Published `SECURITY.md` disclosure policy (`security@rtci.dev`), automated RustSec advisory checks in `audit.yml`, priority advisory notification for `rtci-gov` commercial licensees |
| **5. Post-Quantum & FIPS 140-3 Readiness** (EO 14412, OMB M-26-15, CNSA 2.0) | `SC-13` / NIST IR 8547 | Pure FIPS 203 `ML-KEM-1024` (`0x0202`), hybrid `SecP384r1MLKEM1024` (`0x11ED`), FIPS 204 `ML-DSA-87` (`0x0906`), fail-closed `crypto-aws-lc-fips` runtime guard (`with_require_fips(true)`), runtime CBOM emission |
