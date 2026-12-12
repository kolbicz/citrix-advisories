# Citrix advisories

Short advisories and minimal PoCs for Citrix issues that have been **fixed**, plus the live retest/status
matrix for the remaining findings. These are regression and verification references, not zero-days.

**Current scope:** fixed NetScaler ADC, Citrix Workspace App, and Citrix License Server findings.

| ID | Finding | Fixed | Severity | PoC |
|---|---|---|---|---|
| `LS-2026-01` | License Server `?testmax` vendor-daemon DoS | 11.17.2.0 / 57100 | 7.5 | [advisory](advisories/license-server-testmax-dos/README.md) |
| `NS-2026-N1` | SAN-UPN overflow → packet-engine crash | 14.1-73.66 | 7.5 (5.3 DoS) | [advisory](advisories/n1-san-upn-overflow/README.md) |
| `NS-2026-N2` | One-byte username length → truncation | 14.1-73.66 | 6.8 | [advisory](advisories/n2-username-truncation/README.md) |
| `NS-2026-P1` | `techsupport -description` argument injection | 14.1-73.66 | 5.4 | [advisory](advisories/p1-techsupport-injection/README.md) |
| `CWA-2026-UP1` | Workspace App updater plugin-ID argument injection | CWA 26.10.0.31 / updater 26.10.0.25 | 6.1 | [advisory](advisories/cwa-updater-arg-injection/README.md) |
| `CWA-2026-PS1` | UpdaterService pipe squatting | CWA 26.10.0.31 / updater 26.10.0.25 | Low | [advisory](advisories/cwa-pipe-squatting/README.md) |

## Retest and vendor status

- [Retest — 2026-12-12](docs/REGRESSION-2026-12-12.md) — F3, F6, N5, 02/B, 02/E, F7, BC, P2 still reproduce.
- [Findings matrix / CVSS 3.1](docs/FINDINGS-MATRIX.md) — every finding, rating, and retest status.
- [Vendor / CVE status](docs/VENDOR-STATUS.md) — what is and is not supported by the public record.

**CVE caveat:** no CVE has been **specifically mapped** to these reports, and Citrix has not credited the
reporter or published finding-level details. But Citrix’s 73.66 bulletin includes broad
**CVE-2026-141111 / 141115 / 141121** categories that may cover N1/P1. Citrix has not confirmed the mapping;
this repository does **not** claim that no CVE exists.

The old `citrix-license-server-testmax-dos` repository is archived as a redirect landing page; the
canonical License Server advisory is now in this repository.

## Layout

```text
advisories/     one README per fixed finding
certs/          lab-only client certs for N1/N2
poc/            cert-auth, techsupport, and CWA PoCs
docs/           retest, CVSS matrix, vendor/CVE status
```

## PoC notes

- The certificate PoCs require a cert-auth vserver with
  `certAction -userNameField SubjectAltName:PrincipalName`, `clientCert Mandatory`, and `certs/ca.crt` bound.
- `certs/` contains **lab-only** client certificates and private keys. They are not production credentials.
- The P1 PoC sends a NITRO techsupport request; it requires an authorized management account.
- The CWA full PoC (`poc/cwa-updater-disable`) injects into a Citrix-signed process and sends `MessageType 12`;
  it also exercises the still-unfixed updater auth bypass. Use a disposable lab endpoint. A read-only
  `check_cwa_updater_fix.ps1` verifier is also provided.
- `poc/cwa-pipe-squat.ps1` attempts one extra updater-pipe instance and closes it immediately.
- The N1 sequence intentionally crashes a **vulnerable** packet engine. Do not run it against production.

## Safety

Authorized lab testing only. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
