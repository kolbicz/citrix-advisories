# NS-2026-BC — Missing `basicConstraints` accepted on an intermediate CA

**Status:** **UNPATCHED** — missing-extension chain accepted on NetScaler **14.1-73.66.nc** (2026-12-13); explicit CA:FALSE control rejected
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
> **Confirmed:** 73.66 accepts the **missing-extension** chain; OpenSSL rejects the same chain with
> errors 79/82. A new control with an explicit **`basicConstraints CA:FALSE` + `keyCertSign`** was
> **rejected** (TLS reset), while `CA:TRUE` and the no-basicConstraints chain were accepted. NetScaler
> therefore checks the CA bit when the extension is present, but treats an **absent** extension as
> implicit CA. Missing `certSign`, serverAuth-only EKU, and v1/no-KU controls were rejected.

## Summary

RFC 5280 §4.2.1.9 / §6.1.4(k) requires that a certificate used to verify another certificate have
`basicConstraints.cA == TRUE`. NetScaler treats `keyUsage.certificateSign` as sufficient when
`basicConstraints` is **absent**, so a non-CA certificate can mint client identities. This is not a
blanket disregard of the extension: an explicit `CA:FALSE` is rejected. The defect is the
missing-extension fallback.

This is a narrower variant of the class described in [MS02-050](https://learn.microsoft.com/en-us/security-updates/SecurityBulletins/2002/ms02-050) /
[CVE-2002-0862](https://nvd.nist.gov/vuln/detail/CVE-2002-0862), where CryptoAPI and Internet Explorer
failed to validate Basic Constraints on intermediate certificates. The 2002 issue did not enforce the
CA bit; NetScaler enforces an explicit `CA:FALSE` but accepts omission.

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

Additional controls generated with the same lab CA:

| Intermediate | Result |
|---|---|
| `basicConstraints CA:FALSE` + `keyCertSign` | **rejected** — TLS connection reset |
| no `basicConstraints` + `keyCertSign` | **accepted** — leaf `CN=root` |
| `basicConstraints CA:TRUE`, pathlen 0 | **accepted** — control |

So the acceptance is specifically the **missing-extension fallback**, not a general failure to read
`CA:FALSE`.

## Remediation

Require `basicConstraints` with `cA == TRUE` on every certificate used as an intermediate; reject
`certSign`-only certificates before binding an identity.
