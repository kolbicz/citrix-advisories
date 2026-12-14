# NS-2026-F7 — X.509 name constraints are not enforced

> **Impact:** A leaf issued by a constrained subordinate CA outside its permitted namespace is
> accepted, and the out-of-namespace identity is bound. The lab leaf is `CN=root, O=Evil` under a
> sub-CA permitted only for `O=Partner`; `Subject:CN` binds **`root`**.
>
> **Realistic attacker:** a malicious or compromised constrained sub-CA — for example a partner or
> delegated CA whose `nameConstraints` are supposed to contain it. The attacker does not need the
> root CA key; they need the sub-CA key or the ability to issue through it.
>
> **Requirements:** the target trusts a chain containing a constrained subordinate CA; the attacker
> can obtain a leaf from it outside the permitted namespace; `certAction` uses the relevant field
> (`Subject:CN` here).
>
> **Confirmed:** 73.66 accepts constrained-PKI leaves violating directoryName, RFC822, and DNS
> constraints; permitted controls authenticate. An unknown **critical** extension was also accepted
> in the same lab, a separate RFC 5280 §4.2 issue.

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** Client-certificate authentication with a trusted PKI containing constrained subordinate CAs  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 6.8 Medium — `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N`  
**CWE:** CWE-295  
**CVE:** none known / not mapped

## Summary

NetScaler validates the client-certificate chain but does not enforce the X.509 `nameConstraints`
extension (RFC 5280 §4.2.1.10 / §6.1). A certificate issued by a subordinate CA whose critical name
constraints forbid a name is accepted and the forbidden name is bound as the authenticated user.

The criticality of `nameConstraints` is part of the problem: RFC 5280 says a relying party that does
not understand a critical extension must reject the certificate. NetScaler accepts the constrained
sub-CA and ignores the constraint.

## Setup

```text
python3 poc/netscaler_nc_pki.py
```

This writes `work/ncpki/`. Bind the generated root as a trusted CA:

```text
bind ssl vserver <vserver> -certkeyName nc_root -CA
set authentication certAction <action> -userNameField Subject:CN
```

## PoC

```bash
python3 poc/netscaler_cert_auth.py --target <vserver> \
  --cert work/ncpki/nc_leaf_bad_chain.pem \
  --key work/ncpki/nc_leaf_bad.key
```

Expected log:

```text
marking authv2 session for user: <root>
```

The permitted control (`nc_leaf_good`, `O=Partner`, `CN=alice`) authenticates as `alice`.

## Lab retest — 2026-12-13

Lab retest reproduced acceptance of constrained-PKI leaves violating directoryName, RFC822, and DNS
constraints on 73.66; the permitted controls also authenticated.

## Remediation

Enforce RFC 5280 name constraints for every certificate in the chain, including `directoryName`,
`dNSName`, `rfc822Name`, `uniformResourceIdentifier`, and `iPAddress` forms. Reject unrecognized
critical extensions.
