# Retest — 2026-12-12

**NetScaler:** 14.1-73.66.nc · `192.168.2.99` / cert vserver `192.168.2.152`
**Workspace App:** 26.10.0.31 · driver 26.10.0.4 · updater 26.10.0.25
**Method:** live nFactor certificate flow, SAML POSTs, NITRO, `/var/log/ns.log`, direct TLS.

This is a behavioural retest, not a source diff. “Still works” means the prior effect was reproduced on the
current build.

## NetScaler

| ID | Test | Result | Status |
|---|---|---|---|
| `01/F3` | CN `root/ignored-by-parser`, `Subject:CN` | bound **`root`** | **STILL WORKS** |
| `01/F3` | CN `admin/O=evil`, `Subject:CN` | bound **`admin`** | **STILL WORKS** |
| `01/F6` | SAN UPN `root\0@lab.example` | bound **`root`** | **STILL WORKS** |
| `01/N5` | OU `eng/OU=Domain Admins` | log: `Extracted_groups "eng,Domain Admins"` | **group split still works**; policy effect not retested (LB `.163` down) |
| `02/B` | RSA-SHA1 assertion against RSA-SHA256 action | `n13user` login success | **STILL WORKS** |
| `02/E` | NameID `bob1<!--x-->@lab.example` | bound **`bob1`** | **STILL WORKS** |
| `02/E` | NameID `carol1@lab.example<!--x-->@evil.com` | bound **`carol1@lab.example`** | **STILL WORKS** |
| `10/F7` | constrained sub-CA, `O=Evil,CN=root` | bound **`root`** | **STILL WORKS** |
| `10/F7` | constrained sub-CA, SAN `admin@victim.example` | bound **`admin@victim.example`** | **STILL WORKS** |
| `11/BC` | no-basicConstraints intermediate, leaf `CN=root` | bound **`root`** | **STILL WORKS** |
| `03/P2` | urlset import/export SSRF to controller listener | import 200, export 200, **210-byte loopback body read back** | **STILL WORKS** |
| `07/N4` | TLS ticket from lenient vserver to `clientCert Mandatory` vserver | `.161` / `.162` not reachable | **NOT RETESTED** |
| `05/F1` | >16 KB Certificate message | not retested | **NOT RETESTED** |
| `05/F5` | unknown critical X.509 extension | not retested | **NOT RETESTED** |
| `05/G1` | `nsppe` non-PIE / no canary | static/informational only | **INFORMATIONAL** |

### Notes

- F3 and F6 required temporarily setting `certAction` to `Subject:CN`; F7 used `Subject:CN` and
  `SubjectAltName:RFC822Name`; the original SAN-UPN setting was restored.
- F7/BC required temporarily binding the test root as a CA; the binding and certKeys were removed, and the
  uploaded files were deleted.
- N5 username/group extraction works; its historical policy-hit proof used the LB vserver at `.163`, which
  was down, so the authorization-policy effect was not re-demonstrated.
- P2 was tested as `nsroot`; the original report used a restricted `sysadmin`-policy user. The server-side
  fetch/read-back primitive is confirmed; the privilege boundary was not re-tested.

## Workspace App

| ID | Result | Status |
|---|---|---|
| `CWA-2026-AP1` | driver 26.10.0.4 still accepts the hard-coded-key control IOCTLs | **STILL WORKS** |
| `CWA-2026-UP2` | injected Citrix-signed process still accepted; argument-injection path blocked | **STILL WORKS (auth bypass)** |
| `CWA-2026-AO1` | `aoservice` / Secure Access service not installed on this host | **NOT RETESTED** |
| `CWA-2026-UP1` | fixed updater returns `ExitCode 2147483647` | **FIXED** |
| `CWA-2026-PS1` | 26.10 DACL denies a second pipe instance | **FIXED** |

## Configuration cleanup

- `certAction` restored to `SubjectAltName:PrincipalName` / `Subject:OU`.
- Test CA binding and `nc_root_ca_retest` removed.
- `/nsconfig/ssl/nc_root_retest.crt` and `bc_root_retest.crt` removed.
- No `save ns config` issued.
- P2 listener stopped after the capture.
