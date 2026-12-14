# NS-2026-F6 — NUL byte in SAN UPN truncates the authenticated username

> **Impact:** A CA-signed certificate with SAN UPN `root\0@lab.example` is bound as **`root`**.
> If root is authorized, the certificate authenticates as root without a target credential.
>
> **Requirements:** `certAction -userNameField SubjectAltName:PrincipalName`; a CA/RA that will
> issue a NUL-bearing SAN UPN.
>
> **Confirmed:** 73.66 binds `root`. **6.8** with `AC:H`.
>
> **Realistic scenario:** the CA/RA validates the suffix `@lab.example` of
> `root\0@lab.example`, which is a valid domain; NetScaler then treats the NUL as the end of the
> username and binds `root`. This is the classic null-prefix certificate problem
> ([Marlinspike, 2009](https://www.blackhat.com/presentations/bh-usa-09/MARLINSPIKE/BHUSA09-Marlinspike-DefeatSSL-SLIDES.pdf)).

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-12)  
**Affected:** NetScaler ADC/Gateway client-certificate authentication with  
`certAction -userNameField SubjectAltName:PrincipalName`  
**Reported:** 2026-10-07  
**Public:** 2026-12-12  
**Severity:** 6.8 Medium — `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N`  
**CWE:** CWE-158  
**CVE:** none known / not mapped

## Summary

A NUL byte inside the SAN `userPrincipalName` terminates the extracted username while the rest of
the SAN remains present. A certificate with UPN `root\0@lab.example` is bound as **`root`**.

This is an identity-mapping issue for deployments that authorize `root` and use a CA whose
enrolment policy permits a NUL in the SAN value. A suffix-only or domain-only validation does not
stop it, because the NUL is followed by a valid `@lab.example` suffix.

## PoC

The lab cert is `certs/f6_u02_upn_nul.pem` / `.key`; its SAN UPN is `root\0@lab.example`.

The cert action must use SAN extraction:

```text
set authentication certAction certlab_certact -userNameField SubjectAltName:PrincipalName
```

Run from the repository root:

```powershell
python .\poc\netscaler_cert_auth.py --target 192.168.2.152 `
  --cert .\certs\f6_u02_upn_nul.pem --key .\certs\f6_u02_upn_nul.key
```

Check the bound user:

```text
grep 'marking authv2 session for user' /var/log/ns.log | tail
```

Expected on 73.66:

```text
marking authv2 session for user: <root>
```

## Retest

**2026-12-12, 14.1-73.66.nc:** lab retest authenticated successfully and bound `root`. `nsppe`
stayed up; no config was saved.

## Remediation

- Reject embedded NULs in SAN identity values.
- Compare the full byte string, not a C-string prefix.
- Do not authorize truncated/ambiguous names.
