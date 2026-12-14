# Citrix advisories

Short advisories and minimal PoCs for Citrix issues that are **fixed** or **confirmed unpatched**.
These are regression and verification references.

**Current scope:** fixed and unpatched NetScaler ADC, Citrix Workspace App, and Citrix License Server
findings.

| ID | Finding | Fixed | Severity | PoC |
|---|---|---|---|---|
| `LS-2026-01` | License Server `?testmax` vendor-daemon DoS | 11.17.2.0 / 57100 | 7.5 | [advisory](advisories/license-server-testmax-dos/README.md) |
| `NS-2026-N1` | SAN-UPN overflow → packet-engine crash | 14.1-73.66 | 7.5 (5.3 DoS) | [advisory](advisories/n1-san-upn-overflow/README.md) |
| `NS-2026-N2` | One-byte username length → truncation | 14.1-73.66 | 6.8 | [advisory](advisories/n2-username-truncation/README.md) |
| `NS-2026-P1` | `techsupport -description` argument injection | 14.1-73.66 | 5.4 | [advisory](advisories/p1-techsupport-injection/README.md) |
| `CWA-2026-UP1` | Workspace App updater plugin-ID argument injection | CWA 26.10.0.31 / updater 26.10.0.25 | 6.1 | [advisory](advisories/cwa-updater-arg-injection/README.md) |

## Unpatched advisories

These still reproduce on **14.1-73.66.nc** and have **no fixed build**:

| ID | Finding | Status | Severity | PoC |
|---|---|---|---|---|
| `NS-2026-N4` | TLS session-ticket resumption bypasses `clientCert Mandatory` | **UNPATCHED**; requires session tickets and a shared ticket key | 7.4 | [advisory](advisories/ns-n4-ticket-resume/README.md) |
| `NS-2026-F3` | `/` in CN truncates the authenticated username | **UNPATCHED**; root/admin binding confirmed | 6.8 | [advisory](advisories/ns-f3-cn-slash/README.md) |
| `NS-2026-F6` | NUL in SAN UPN truncates the authenticated username | **UNPATCHED**; root binding confirmed | 6.8 | [advisory](advisories/ns-f6-san-nul/README.md) |
| `NS-2026-N5` | `/` in OU injects an additional group | **UNPATCHED**; group split and policy effect confirmed | 6.8 | [advisory](advisories/ns-n5-ou-slash/README.md) |
| `NS-2026-F7` | X.509 name constraints not enforced | **UNPATCHED**; constrained-PKI leaves accepted | 6.8 | [advisory](advisories/ns-f7-name-constraints/README.md) |
| `NS-2026-BC` | Missing `basicConstraints` intermediate accepted | **UNPATCHED**; leaf signed as `root` accepted | 6.8 | [advisory](advisories/ns-bc-missing-basicconstraints/README.md) |
| `NS-2026-F4` | DTLS accepts a certless association despite Mandatory client cert | **UNPATCHED**; policy bypass, no protected access claimed | 5.3 | [advisory](advisories/ns-f4-dtls-certless/README.md) |
| `NS-2026-F5` | Unknown critical X.509 extension accepted | **UNPATCHED**; CA-signed cert accepted | 4.3 | [advisory](advisories/ns-f5-critical-extension/README.md) |
| `NS-2026-EM1` | `Subject:Email` maps valid certs to `Anonymous` | **UNPATCHED**; mapping misbehavior | 4.3 | [advisory](advisories/ns-em1-subject-email/README.md) |
| `NS-2026-LD1` | Long Subject DN changes identity/group extraction | **UNPATCHED**; order-dependent edge behavior | 4.3 | [advisory](advisories/ns-ld1-long-dn/README.md) |

## Vendor status

- [Vendor / CVE status](docs/VENDOR-STATUS.md) — what is and is not supported by the public record.

**CVE caveat:** no CVE has been **specifically mapped** to these reports, and Citrix has not credited the
reporter or published finding-level details. But Citrix’s 73.66 bulletin includes broad
**CVE-2026-141111 / 141115 / 141121** categories that may cover N1/P1. Citrix has not confirmed the mapping;
this repository does **not** claim that no CVE exists.

The old `citrix-license-server-testmax-dos` repository is archived as a redirect landing page; the
canonical License Server advisory is now in this repository.

## Layout

```text
advisories/     one README per finding
certs/          lab-only client certs for N1/N2/F3/F6/N5
poc/            cert-auth, techsupport, and CWA PoCs
docs/           vendor/CVE status
```

## PoC notes

- The certificate PoCs require a cert-auth vserver with `clientCert Mandatory` and `certs/ca.crt` bound.
  N1/N2/F6 use `certAction -userNameField SubjectAltName:PrincipalName`; F3/N5 use `Subject:CN`.
- `certs/` contains **lab-only** client certificates and private keys. They are not production credentials.
- The P1 PoC sends a NITRO techsupport request; it requires an authorized management account.
- The CWA full PoC (`poc/cwa-updater-disable`) injects into a Citrix-signed process and sends `MessageType 12`;
  it also exercises the still-unfixed updater auth bypass. Use a disposable lab endpoint. A read-only
  `check_cwa_updater_fix.ps1` verifier is also provided.
- The N1 sequence intentionally crashes a **vulnerable** packet engine. Do not run it against production.

## Safety

Authorized lab testing only. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
