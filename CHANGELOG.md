# Changelog

## 1.0.0 — 2026-12-11

- Initial umbrella repository.
- Added fixed NetScaler advisories:
  - `NS-2026-N1` SAN-UPN overflow / PE crash
  - `NS-2026-N2` username-length truncation
  - `NS-2026-P1` techsupport argument injection
- Added `CWA-2026-UP1` Workspace App updater plugin-ID argument injection (fixed 26.10.0.25),
  plus a read-only fix verifier. Unfixed Workspace App findings are not published.
- Added `CWA-2026-PS1` UpdaterService pipe squatting (fixed 26.10 DACL) with a minimal second-instance test.
- Added the actual `poc/cwa-updater-disable` injector + `MessageType 12` PoC. It exercises the
  still-unfixed updater auth bypass; use only on a disposable lab endpoint.
- Added 2026-12-12 retest, CVSS 3.1 findings matrix, and precise vendor/CVE status. N1/P1 may fall under
  Citrix's broad 73.66 CVEs; no specific mapping, credit, or finding-level documentation was found.
- Moved the Citrix License Server `?testmax` advisory, docs, and PoC into
  `advisories/license-server-testmax-dos/`. The old repository is archived as a redirect landing page.
- Added minimal cert-auth and NITRO PoCs plus lab certs.
