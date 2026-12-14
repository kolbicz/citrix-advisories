# NS-2026-BC — Missing `basicConstraints` accepted on an intermediate CA

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** Client-certificate chain validation with a trusted PKI  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 6.8 Medium — `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N`  
**CWE:** CWE-295  
**CVE:** none assigned

> **Impact:** An intermediate certificate with `keyUsage=certificateSign` but **no `basicConstraints`**
> is accepted as a CA. A leaf it signs as `CN=root` authenticates as **`root`**.
>
> **Requirements:** a trusted chain containing such a non-CA intermediate; the attacker can obtain a
> leaf signed by it. The intermediate must chain to a trusted root.
>
> **Confirmed:** 73.66 accepts the chain; OpenSSL rejects the same chain with errors 79/82. Missing
> `certSign`, serverAuth-only EKU, and v1/no-KU controls were rejected.

## Summary

RFC 5280 §4.2.1.9 / §6.1.4(k) requires that a certificate used to verify another certificate have
`basicConstraints.cA == TRUE`. NetScaler treats `keyUsage.certificateSign` as sufficient even when
`basicConstraints` is absent, so a non-CA certificate can mint client identities.

## PoC

Generate the PKI:

```bash
python3 .\poc\netscaler_nobc_pki.py
```

Then authenticate with:

```bash
python3 .\poc\netscaler_cert_auth.py --target <vserver> \
  --cert .\poc\nc2_leaf_root_chain.pem --key .\poc\nc2_leaf_root.key
```

The leaf signed by `nc2_int_nobc` authenticates as `root`; the valid-CA control authenticates as
`alice`.

## Retest — 2026-12-13

The audit reproduced the `root` binding on 73.66; OpenSSL rejects the chain with `INVALID_CA` (79)
and strict-mode error 82.

## Remediation

Require `basicConstraints` with `cA == TRUE` on every certificate used as an intermediate; reject
`certSign`-only certificates before binding an identity.
