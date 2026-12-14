# Changelog

## 1.0.2 — 2026-12-13

- Removed the downgraded `NS-2026-F2` anonymous-fail-open advisory from the public repo.
- Restored the fixed `NS-2026-P1` techsupport advisory; the below-6 cleanup applies only to unpatched advisories.
- Updated `NS-2026-N5`: delayed counter read (5 s) confirms the injected group hits the ALLOW policy; removed the earlier zero-hit caveat.
- Updated `NS-2026-BC`: explicit `CA:FALSE` + `keyCertSign` control is rejected; only the missing-extension fallback is accepted. Added the MS02-050 / CVE-2002-0862 precedent.
- Tightened the threat models on F3/F6/N5 and removed the 8.1 alternatives; F3/N5 are now framed as DN-string injection (CWE-74/CWE-138), F6 as null-prefix (CWE-158).
- N5 controls: `eng/OU=Domain Admins` splits, `eng/Domain Admins` does not, and `x/CN=root` does not override a real CN.
- N4: clarified the default-profile precondition, noted TLS 1.3 was untested, and recorded that N4b inherits 7.4 only as a conditional ceiling (practical ~5.3); NewSessionTicket renewal remains untested.
- Corrected fixed-build references to **14.1-73.64** (verified on 73.66) in N1/N2/P1 and the vendor page.
- Fixed F7/BC PoC commands/setup, generated-file ignores, CVE wording, and CVSS prefixes.
- Added medium unpatched client-certificate advisories:
  - `NS-2026-F7` X.509 name constraints not enforced
  - `NS-2026-BC` missing `basicConstraints` intermediate accepted
- Added the F7/BC PoC scripts.

## 1.0.1 — 2026-12-12

- Added unpatched NetScaler advisories:
  - `NS-2026-F3` `/` in CN truncates username
  - `NS-2026-F6` NUL in SAN UPN truncates username
  - `NS-2026-N5` `/` in OU injects a group
  - `NS-2026-N4` shared session-ticket key bypasses `clientCert Mandatory` (N4a cross-profile, N4b pre-hardening ticket)
- Added the matching F3/F6/N5 lab certificates and linked the cert-auth PoC.
- Removed the Low-rated `CWA-2026-PS1` pipe-squatting advisory from the public repo.

## 1.0.0 — 2026-12-11

- Initial umbrella repository.
- Added fixed NetScaler advisories:
  - `NS-2026-N1` SAN-UPN overflow / PE crash
  - `NS-2026-N2` username-length truncation
  - `NS-2026-P1` techsupport argument injection
- Added `CWA-2026-UP1` Workspace App updater plugin-ID argument injection (fixed 26.10.0.25),
  plus a read-only fix verifier. Unfixed Workspace App findings are not published.
- Added the actual `poc/cwa-updater-disable` injector + `MessageType 12` PoC. It exercises the
  still-unfixed updater auth bypass; use only on a disposable lab endpoint.
- Added precise vendor/CVE status. N1/P1 may fall under
  Citrix's broad 73.66 CVEs; no specific mapping, credit, or finding-level documentation was found.
- Moved the Citrix License Server `?testmax` advisory, docs, and PoC into
  `advisories/license-server-testmax-dos/`. The old repository is archived as a redirect landing page.
- Added minimal cert-auth and NITRO PoCs plus lab certs.
