# NS-2026-F5 — Unknown critical X.509 extension accepted

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** Client-certificate validation with a CA-signed certificate  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 4.3 Medium — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`  
**CWE:** CWE-295  
**CVE:** none assigned

> **Impact:** A CA-signed client certificate carrying an unrecognized **critical** extension is
> accepted and binds its username, instead of being rejected. A critical extension is precisely a
> statement that relying parties must understand it.
>
> **Requirements:** a CA will issue the custom critical extension; client-certificate authentication
> is enabled.
>
> **Confirmed:** 73.66 accepts both critical and non-critical private-extension certificates; no
> privileged access was demonstrated, hence only `I:L`.

## Summary

RFC 5280 §4.2 requires a relying party to reject a certificate containing a critical extension it
does not recognize. NetScaler ignores the unknown critical extension and authenticates the
certificate.

## PoC

Generate the test certs with the lab CA:

```bash
set NS_LAB_DIR=<dir with ca.crt and ca.key>
python3 .\poc\gen_f5.py
```

Authenticate with the critical-extension cert:

```bash
python3 .\poc\netscaler_cert_auth.py --target <vserver> \
  --cert <NS_LAB_DIR>/f5crit.pem --key <NS_LAB_DIR>/f5crit.key
```

The `f5crit` cert authenticates; the non-critical control is expected to authenticate.

## Retest — 2026-12-13

The audit reproduced acceptance of both certs on 73.66; a private OID marked critical did not cause
rejection.

## Remediation

Reject any client certificate carrying an unrecognized critical extension, including intermediates
in the chain.
