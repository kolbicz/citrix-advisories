# NS-2026-F4 — DTLS accepts a certless association despite `clientCert Mandatory`

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** DTLS-enabled Gateway vserver with `Client Cert Required: Mandatory`  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 5.3 Medium — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`  
**CWE:** CWE-287, CWE-420  
**CVE:** none assigned

> **Impact:** A client with no certificate can complete a **DTLS 1.0** association to a vserver whose
> TCP TLS policy requires `clientCert Mandatory`. TCP correctly rejects the same client with alert 40.
>
> **Requirements:** DTLS enabled on the Gateway vserver. The DTLS channel is gated downstream at the
> CGP/STA layer, and no protected-resource access was demonstrated.
>
> **Confirmed:** 73.66 accepts certless DTLS 1.0; DTLS 1.2 was rejected as unsupported. This is an
> enforcement-consistency issue, not a demonstrated authentication bypass.

## Summary

The TCP TLS path enforces `Client Cert Required: Mandatory`, but the DTLS path answers and completes
a certless ClientHello. The policy is therefore inconsistent across transports.

## Reproduction

TCP control:

```bash
openssl s_client -connect <gateway>:443 -tls1_2 -brief
```

Expected: handshake failure without a client certificate.

DTLS path:

```bash
openssl s_client -connect <gateway>:443 -dtls1_2
```

On the lab, DTLS 1.2 was unsupported; the audit used its DTLS/UDT client and observed a certless
DTLS 1.0 association. The CGP/STA gate dropped the traffic, so this is scored as a policy bypass
(`I:L`), not protected-resource access.

## Remediation

Apply the same client-certificate requirement to DTLS as to TCP TLS, or disable DTLS on vservers
that require client certificates until the policy is consistent.
