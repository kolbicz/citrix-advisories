# NS-2026-F7 — X.509 name constraints are not enforced

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** Client-certificate authentication with a trusted PKI containing constrained subordinate CAs  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 6.8 Medium — `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N`  
**CWE:** CWE-295  
**CVE:** none assigned

> **Impact:** A leaf issued by a constrained sub-CA outside its permitted namespace is accepted, and the
> out-of-namespace identity is bound — for example `admin@victim.example`.
>
> **Requirements:** the target trusts a CA chain containing a constrained subordinate CA; the attacker
> can obtain a certificate from that sub-CA outside its name constraints.
>
> **Confirmed:** 73.66 accepts constrained-PKI leaves violating directoryName, RFC822, and DNS
> constraints; permitted controls also authenticate.

## Summary

NetScaler validates the client-certificate chain but does not enforce the X.509 `nameConstraints`
extension (RFC 5280 §4.2.1.10 / §6.1). A certificate issued by a subordinate CA whose critical name
constraints forbid a name is accepted and the forbidden name is bound as the authenticated user.

This breaks the containment property of delegated/constrained CAs in enterprise PKI, partner CAs,
and segmented PKIs.

## PoC

Generate the constrained lab PKI:

```bash
python3 .\poc\netscaler_nc_pki.py
```

Present a violating leaf with `poc/netscaler_cert_auth.py`:

```bash
python3 .\poc\netscaler_cert_auth.py --target <vserver> \
  --cert .\work\ncpki\nc_leaf_bad_chain.pem --key .\work\ncpki\nc_leaf_bad.key
```

The certificate that violates its issuer’s name constraints authenticates; the permitted control
also authenticates.

## Retest — 2026-12-13

The audit reproduced acceptance of constrained-PKI leaves violating directoryName, RFC822, and DNS
constraints, including `admin@victim.example`, on 73.66.

## Remediation

Enforce RFC 5280 name constraints for every certificate in the chain, including `directoryName`,
`dNSName`, `rfc822Name`, `uniformResourceIdentifier`, and `iPAddress` forms.
