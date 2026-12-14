# NS-2026-N2 — one-byte username length → truncation

**Fixed in:** NetScaler ADC **14.1-73.64.nc**; verified on **14.1-73.66.nc** (2026-12-09)  
**Earlier build:** 14.1-73.46.nc and earlier  
**Severity:** 6.8 Medium (conditional on CA enrolment policy)  
**Component:** `nsppe` client-certificate SAN username extraction (`certAction`)

## Summary

The extracted SAN username length was stored in a single byte. A 260-byte UPN was treated as
`260 mod 256 = 4` bytes.

Minimal repro certificate:

```text
root + 244x"A" + "@lab.example"
```

On the old build it was bound as **`root`**. A CA that validates only the domain suffix would accept the
requested UPN, making this an identity-mapping issue for deployments that authorize `root`.

73.66 caps over-long SAN values to 128 bytes and binds them as **`Anonymous`** instead of truncating them to a
short privileged name.

## PoC

Prerequisites are the same as N1: cert-auth vserver with
`certAction -userNameField SubjectAltName:PrincipalName`, `clientCert Mandatory`, and `certs/ca.crt` bound.

From the repo root:

```powershell
python .\poc\netscaler_cert_auth.py --target 192.168.2.152 `
  --cert .\certs\n2_c260_root_domain.pem --key .\certs\n2_c260_root_domain.key
```

Check the bound user in `/var/log/ns.log`:

```text
marking authv2 session for user: <root>       # vulnerable
marking authv2 session for user: <Anonymous>  # fixed
```

The non-domain `n2_c260_root` fixture is also included.

## Notes

- Requires a trusted CA whose enrolment policy permits the long UPN.
- The fix is a length bound; the separate fail-open behavior (`Anonymous` login) remains.
- Lab-only certs; CA expires 2027, leaves 2028.
