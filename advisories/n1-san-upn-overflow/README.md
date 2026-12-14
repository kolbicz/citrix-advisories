# NS-2026-N1 — SAN-UPN overflow → packet-engine crash

**Fixed in:** NetScaler ADC **14.1-73.64.nc**; verified on **14.1-73.66.nc** (2026-12-09)  
**Earlier build:** 14.1-73.46.nc and earlier  
**Severity:** 7.5 High (memory corruption); demonstrated impact 5.3 (DoS)  
**Component:** `nsppe` client-certificate SAN username extraction (`certAction`)

## Summary

A client certificate with a long SAN `userPrincipalName` (600 bytes in the minimal repro) overflows a
packet-engine structure during username extraction. The poisoning login succeeds; the next request that reaches
the AAA client URL handler crashes `nsppe`.

The trigger is a **deferred two-step** sequence:

1. Login with the 600-byte UPN certificate — succeeds, no immediate crash.
2. Login with a control certificate — the packet engine crashes/restarts.

The 700-byte standalone case was tested earlier and did **not** crash; **600 bytes is the confirmed poison
length**.

## Fixed behavior

73.66 adds a length guard in the extraction path:

```c
if ( v18 < 0x81 ) { ... }
else {
    v9 = (v9 & 0xffffffffffff0000) | 0x80;
    "STA username length %u exceeds %u, truncating"
}
```

An over-long SAN is capped to 128 bytes and binds `Anonymous`; the following login no longer crashes the PE.
The old function was `sub_8dadb0`; the fixed one is `sub_916850` in 73.66.

**Note:** this is a length bound, not a rejection. The separate fail-open behavior remains: an over-long or
unparsable SAN still produces a successful `Anonymous` session instead of failing closed.

## PoC

Prerequisites:

- cert-auth vserver with `certAction certlab_certact -userNameField SubjectAltName:PrincipalName`
- `clientCert Mandatory`
- lab CA `certs/ca.crt` bound to the vserver

From the repo root:

```powershell
# 1. poison
python .\poc\netscaler_cert_auth.py --target 192.168.2.152 `
  --cert .\certs\n1_c600.pem --key .\certs\n1_c600.key

# 2. trip
python .\poc\netscaler_cert_auth.py --target 192.168.2.152 `
  --cert .\certs\n2_c120.pem --key .\certs\n2_c120.key
```

On 73.46 the second command times out and `nsppe` restarts. On 73.66 both commands succeed, the first binds
`Anonymous`, and the PE PID stays unchanged.

## Notes

- `certs/` contains lab-only keys/certs; the CA expires 2027 and the leaves 2028.
- The PoC does not attempt code execution; it only reproduces the crash/regression.
- Fixed vendor confirmation: 73.66 code path.
