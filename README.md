# NIS2 & DORA Compliance Guard Lite — JetBrains IDE Plugin

**100% Free, Offline, Zero-Egress** EU NIS2 (Directive (EU) 2022/2555) & DORA (Regulation (EU) 2022/2554) static compliance inspection plugin for all JetBrains IDEs (IntelliJ IDEA, PyCharm, WebStorm, GoLand, Rider, PhpStorm, CLion, RustRover, DataGrip — `2024.2+` through `2026.3+`).

## Highlights
- **100% Zero-Egress Local JVM Engine:** Zero network calls, zero telemetry, zero third-party runtime dependencies. Verified in CI with an automated Goodhart negative-control gate (`scripts/verify_zero_egress.py`).
- **16 Deterministic Inspections:**
  - **RFC 9116 `security.txt` (`NIS2-07`):** Mandatory `Contact:`, `Expires:` presence & expiration check, `Canonical:`, HTTPS enforcement.
  - **Dependency, SBOM & CVE Hygiene (`NIS2-04`, `NIS2-08`):** Unpinned `:latest` images, CycloneDX/SPDX SBOM JSON validation, wildcard dependency ranges, plaintext `http://` registries, and offline checks for high-impact CVEs (Log4Shell, Spring4Shell, lodash, minimist, PyYAML, jackson-databind).
  - **TLS, CORS, CSP & HSTS Hazards (`NIS2-05`, `NIS2-09`):** Deprecated TLS 1.0/1.1 & SSLv2/3, disabled cert verification, weak ciphers, wildcard CORS + credentials, unsafe CSP, disabled HSTS.
  - **Dockerfile & Kubernetes Hardening (`NIS2-06`, `NIS2-10`):** `USER root` / missing non-root `USER`, hardcoded `ENV`/`ARG` secrets, `ADD http://`, `chmod 777`, K8s `privileged: true`, `runAsNonRoot: false`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, `hostNetwork`/`hostPID`, writable rootfs, plaintext `Secret` `stringData`.
  - **DORA ICT Resilience & RoI (`DORA-01..06`, `NIS2-01..03`):** Mathematical ISO 17442 LEI Mod 97-10 checksums, DORA Register of Information CSV completeness, Art. 19 4h/72h/30d & NIS2 Art. 23 24h/72h SLAs, audit retention (>= 365d), backup/RTO/RPO, TLPT & DR drill freshness, exit strategies.
- **1-Click `Alt+Enter` Quick-Fixes, Pre-Commit VCS Gate & SHA-256 Audit Evidence Pack.**

## Links & Pro Edition
- **Pro Edition (#37721):** [NIS2 & DORA Live Compliance Guard Pro on JetBrains Marketplace](https://plugins.jetbrains.com/plugin/37721-nis2--dora-live-compliance-guard)
- **Free Online Check:** [NIS2 & DORA Readiness Check](https://liebreichsoftware.com/tools/de/dora-nis2-check/)
- **EU Compliance Suite & Support:** [liebreichsoftware.com/apps](https://liebreichsoftware.com/apps/#jetbrains-marketplace) · [Support](https://liebreichsoftware.com/support.html) (all German B2B service packages quoted as final prices per § 19 UStG, no VAT charged).
