# Citrix advisories

Short advisories and minimal PoCs for Citrix issues that have been **fixed**. These are regression and
verification references, not zero-days.

**Current scope:** fixed NetScaler ADC and Citrix Workspace App findings.

| ID | Finding | Fixed | Severity | PoC |
|---|---|---|---|---|
| `NS-2026-N1` | SAN-UPN overflow → packet-engine crash | 14.1-73.66 | 7.5 (5.3 DoS) | [advisory](advisories/n1-san-upn-overflow/README.md) |
| `NS-2026-N2` | One-byte username length → truncation | 14.1-73.66 | 6.8 | [advisory](advisories/n2-username-truncation/README.md) |
| `NS-2026-P1` | `techsupport -description` argument injection | 14.1-73.66 | 5.4 | [advisory](advisories/p1-techsupport-injection/README.md) |
| `CWA-2026-UP1` | Workspace App updater plugin-ID argument injection | CWA 26.10.0.31 / updater 26.10.0.25 | 6.1 | [advisory](advisories/cwa-updater-arg-injection/README.md) |
| `CWA-2026-PS1` | UpdaterService pipe squatting | CWA 26.10.0.31 / updater 26.10.0.25 | Low | [advisory](advisories/cwa-pipe-squatting/README.md) |

Related: [Citrix License Server `?testmax` DoS](https://github.com/kolbicz/citrix-license-server-testmax-dos).

## Layout

```text
advisories/     one README per finding
certs/          lab-only client certs for N1/N2
poc/            cert-auth, techsupport, and CWA updater fix checks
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
