# Findings matrix — status and potential CVSS 3.1

**As of:** 2026-12-12  
**Scores:** reporter estimates, CVSS 3.1. Citrix’s December 2026 NetScaler bulletin uses CVSS 4.0, so the
numbers are not directly comparable.

## Fixed / changed

| ID | Product | Finding | Fixed in | CVSS 3.1 | CVE note |
|---|---|---|---|---|---|
| `LS-2026-01` | License Server | `?testmax` vendor-daemon DoS | 11.17.2.0 / 57100 | **7.5** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | No public CVE |
| `NS-2026-N1` | NetScaler | SAN-UPN overflow → PE crash | 14.1-73.66 | **7.5** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H`; demonstrated DoS **5.3** | **May be CVE-2026-141111 / 141115**; unconfirmed |
| `NS-2026-N2` | NetScaler | 1-byte username length / truncation | 14.1-73.66 | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-P1` | NetScaler | `techsupport -description` injection | 14.1-73.66 | **5.4** `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` | **May be CVE-2026-141121**; unconfirmed |
| `CWA-2026-UP1` | Workspace App | updater plugin-ID argument injection | 26.10.0.25 | **6.1** `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L` | No public CVE |
| `CWA-2026-PS1` | Workspace App | updater pipe squatting | 26.10 DACL | **3.3** `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | No public CVE |

## Confirmed unpatched — 2026-12-12

| ID | Product | Finding | CVSS 3.1 | CVE note |
|---|---|---|---|---|
| `NS-2026-F2` | NetScaler | Missing/unparsable SAN username fails open to `Anonymous` | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-02A` | NetScaler | SAML audience check skipped when only the Response is signed | **8.1** conditional `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-02C` | NetScaler | Audience restriction unchecked when `-audience` unset | **5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | No specific public CVE found |
| `NS-2026-09` | NetScaler | SAML replay + missing/wrong Destination and Recipient | **6.8** `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-P2` | NetScaler | `policy urlset` SSRF with full response read-back | **7.1** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` | No specific public CVE found |
| `NS-2026-F3` | NetScaler | `/` in CN truncates the username | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-F6` | NetScaler | NUL in SAN UPN truncates the username | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-N5` | NetScaler | `/` in OU splits a group | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-02B` | NetScaler | RSA-SHA1 accepted against RSA-SHA256 action | **5.3** `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N` | No specific public CVE found |
| `NS-2026-02E` | NetScaler | NameID truncated at XML comment | **3.1** `AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N` | No specific public CVE found |
| `NS-2026-F7` | NetScaler | X.509 name constraints not enforced | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `NS-2026-BC` | NetScaler | Missing `basicConstraints` accepted as CA | **6.8** `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N` | No specific public CVE found |
| `CWA-2026-AP1` | Workspace App | App Protection driver control-plane weakness | **7.1** `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | No public CVE |
| `CWA-2026-UP2` | Workspace App | updater caller-authentication bypass | **6.1** `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L` | No public CVE |

## Known, not retested

| ID | Product | Finding | CVSS 3.1 | Status |
|---|---|---|---|---|
| `NS-2026-N4` | NetScaler | TLS ticket resumption crosses client-auth vserver | **6.5** `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N` | `.161` / `.162` unreachable |
| `CWA-2026-AO1` | Workspace App | `aoservice.exe` named-pipe DoS | **5.5** `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` | Secure Access service not installed |

## Low / informational

| ID | Product | Finding | CVSS 3.1 |
|---|---|---|---|
| `NS-2026-F1` | NetScaler | >16 KB Certificate message rejected | **3.7** `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| `NS-2026-F5` | NetScaler | Unknown critical X.509 extension accepted | **3.1** `AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| `NS-2026-G1` | NetScaler | `nsppe` non-PIE / no conventional canary | Informational; no score |
| `CWA-2026-WER` | Workspace App | WER `WM_COPYDATA` UI-spoofing path | **2.8** `AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N` |
| `CWA-2026-TOCTOU` | Workspace App | duplicate-message guard race | **2.5** `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| `CWA-2026-HKLM` | Workspace App | plugin-ID HKLM subkey injection (static) | **3.3** `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |

## Excluded

- `NS-2026-02D` — audience prefix; live test is exact-match; negative/withdrawn.
- `NS-2026-08` — GUI cookie/key; live cookie contains an opaque token, not the password; withdrawn.
- `N23` — latent older-build phpseclib issue; not reproduced on 73.46/73.66.

## CVE caveat

“No specific public CVE found” is not the same as “no CVE exists.” Citrix’s 73.66 bulletin contains broad
CVE categories that may cover `N1` and `P1`:

- **CVE-2026-141111** — multiple memory overflows in Gateway/AAA virtual-server handling.
- **CVE-2026-141115** — memory overflows in SSL/TLS/DTLS processing.
- **CVE-2026-141121** — privilege escalation in the management plane (CWE-74).

Citrix has not confirmed whether those CVEs correspond to these reports. See
[VENDOR-STATUS.md](VENDOR-STATUS.md).
