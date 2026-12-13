# NS-2026-F1 — TLS client Certificate messages over 16 KB or split across records are rejected

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** SSL vservers with `Client Auth: ENABLED` / client-certificate authentication  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 3.7 Low — `AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L`  
**CWE:** CWE-20, CWE-400  
**CVE:** none assigned

## Summary

The NetScaler TLS stack caps the client **Certificate** handshake message at approximately
**0x4000 (16,384) bytes** and does not reliably reassemble a handshake message split across
multiple TLS records.

Consequences:

- A client certificate chain whose DER-encoded Certificate message exceeds the cap is rejected
  with a fatal `illegal_parameter` alert.
- A valid Certificate message fragmented across two TLS records is reset, even when the
  unfragmented message is accepted.

This is a protocol/interoperability and availability defect, not a memory-safety issue.

## Preconditions

- Target SSL vserver has client-certificate authentication enabled.
- The client’s certificate chain produces a Certificate message larger than one TLS record or
  above the implementation cap.
- No target credentials are required; the failure occurs during the TLS handshake.

## PoC

Generate CA-signed client certificates with different padding sizes. The script requires a lab CA
certificate and key trusted by the target vserver:

```bash
python3 .\poc\gen_f1_sizes.py <ca-dir> <out-dir>
```

It writes `f1small.pem`, `f1mid.pem`, and `f1big.pem`, with corresponding keys.

Test the small certificate:

```bash
openssl s_client -connect <vserver>:443 -tls1_2 \
  -cert <out-dir>/f1small.pem -key <out-dir>/f1small.key
```

Test the large certificate:

```bash
openssl s_client -connect <vserver>:443 -tls1_2 \
  -cert <out-dir>/f1big.pem -key <out-dir>/f1big.key
```

## Expected result

Lab observation on 73.41/73.46 with stock OpenSSL:

```text
f1small   752 B       single record   -> handshake completes
f1mid   9,777 B       single record   -> handshake completes
f1big  24,777 B      two TLS records   -> fatal alert illegal_parameter (47)
```

A custom client that sends the same valid Certificate message split into small TLS records is
reset, while the unfragmented message is accepted.

## Impact

Clients whose certificate chain exceeds the single-record limit cannot authenticate to the
vserver. Middleboxes that fragment TLS records can have the same effect. The result is an
availability/interoperability failure for legitimate certificate-authenticated clients.

There is no packet-engine crash or memory corruption in the tested cases.

## Retest — 2026-12-13

Against `certlab_gw` at `192.168.2.151:443` on **14.1-73.66.nc**, using the generated certificates:

```text
f1small   752 B   -> CONNECTION ESTABLISHED
f1mid   9,777 B   -> CONNECTION ESTABLISHED
f1big  24,777 B   -> connection reset during handshake
```

The 73.66 result matches the earlier 73.41/73.46 boundary. `nsppe` stayed alive; no crash.

## Remediation

- Reassemble handshake messages across TLS records as required by RFC 5246 §6.2.1 and
  RFC 8446 §5.1.
- Raise or make configurable the 16 KB client Certificate limit.
- Return an appropriate fatal alert rather than silently resetting valid fragmented messages.

## Scope and limitation

- Last confirmed on **14.1-73.66.nc** (2026-12-13).
- Default client-auth-disabled vservers are unaffected.
- The issue is Low severity: it affects certificate-authenticated clients with large or fragmented
  chains, not confidentiality or integrity.
