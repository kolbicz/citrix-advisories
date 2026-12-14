# NS-2026-EM1 — `Subject:Email` mapping fails valid certificates to `Anonymous`

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** `certAction -userNameField Subject:Email`  
**Reported:** 2026-12-13  
**Public:** 2026-12-13  
**Severity:** 4.3 Medium — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`  
**CWE:** CWE-636, CWE-287  
**CVE:** none assigned

> **Impact:** Every tested `Subject:Email` certificate mapped to **`Anonymous`** even though the
> certificate carried an email address. `Subject:O`, `Subject:OU`, and SAN RFC822 controls worked.
>
> **Requirements:** `certAction -userNameField Subject:Email`; a CA-signed certificate with an email
> address. No target credential is required.
>
> **Confirmed:** 73.66 maps the valid certs to `Anonymous`; no privileged `Anonymous` access was
> demonstrated, hence `I:L`.

## Summary

The `Subject:Email` extraction mode fails to read the standard `emailAddress` RDN and falls back to
`Anonymous`. Deployments that select `Subject:Email` therefore do not bind the certificate’s email
identity.

## Reproduction

Generate a CA-signed certificate containing:

```text
subject: CN=<name>, E=<name>@lab.example
```

Configure:

```text
set authentication certAction <action> -userNameField Subject:Email
```

Run:

```bash
python3 .\poc\netscaler_cert_auth.py --target <vserver> \
  --cert <cert>.pem --key <cert>.key
```

NetScaler logs the extraction failure and marks the session as `Anonymous`.

## Retest — 2026-12-13

The audit reproduced the `Anonymous` mapping for all tested `Subject:Email` variants on 73.66.

## Remediation

Extract the standard `emailAddress` RDN for `Subject:Email`, or fail closed rather than mapping to
`Anonymous`.
