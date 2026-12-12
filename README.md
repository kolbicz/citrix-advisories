# Citrix advisories

Short advisories and minimal PoCs for Citrix issues that have been **fixed**. These are regression and
verification references, not zero-days.

**Current scope:** NetScaler ADC findings fixed in **14.1-73.66.nc** (2026-12-09).

| ID | Finding | Fixed | Severity | PoC |
|---|---|---|---|---|
| `NS-2026-N1` | SAN-UPN overflow → packet-engine crash | 14.1-73.66 | 7.5 (5.3 DoS) | [advisory](advisories/n1-san-upn-overflow/README.md) |
| `NS-2026-N2` | One-byte username length → truncation | 14.1-73.66 | 6.8 | [advisory](advisories/n2-username-truncation/README.md) |
| `NS-2026-P1` | `techsupport -description` argument injection | 14.1-73.66 | 5.4 | [advisory](advisories/p1-techsupport-injection/README.md) |

Related: [Citrix License Server `?testmax` DoS](https://github.com/kolbicz/citrix-license-server-testmax-dos).

## Layout

```text
advisories/     one README per finding
certs/          lab-only client certs for N1/N2
poc/            minimal cert-auth and techsupport checks
```

## PoC notes

- The certificate PoCs require a cert-auth vserver with
  `certAction -userNameField SubjectAltName:PrincipalName`, `clientCert Mandatory`, and `certs/ca.crt` bound.
- `certs/` contains **lab-only** client certificates and private keys. They are not production credentials.
- The P1 PoC sends a NITRO techsupport request; it requires an authorized management account.
- The N1 sequence intentionally crashes a **vulnerable** packet engine. Do not run it against production.

## Safety

Authorized lab testing only. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
