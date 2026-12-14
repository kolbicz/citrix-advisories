# NS-2026-LD1 — Long Subject DN changes identity/group extraction by field order

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** `certAction` username/group extraction from long Subject DNs  
**Reported:** 2026-12-13  
**Public:** 2026-12-13  
**Severity:** 4.3 Medium — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`  
**CWE:** CWE-20, CWE-863  
**CVE:** none assigned

> **Impact:** With a long Subject DN, an early `CN=root` was bound as **`root`**, while placing the
> same CN late in the DN produced **`Anonymous`**. Long-DN OU extraction also truncated group output.
>
> **Requirements:** a CA-signed certificate with a long Subject DN and controlled RDN ordering;
> `certAction` extraction from Subject CN/OU.
>
> **Confirmed:** 73.66 shows the order-dependent binding and group truncation. This is an edge-case
> mapping defect; no separate privileged-resource demonstration is claimed.

## Summary

Username/group extraction from very long Subject DNs is position-dependent. The same identity can
bind as a privileged name or as `Anonymous` depending on where the CN appears, and long OU values
can be truncated.

## Reproduction

Create a CA-signed certificate with:

```text
subject: O=<long value>, ..., CN=root, ..., OU=<long value>
```

Try the CN early and late in the DN, then authenticate with:

```bash
python3 .\poc\netscaler_cert_auth.py --target <vserver> \
  --cert <cert>.pem --key <cert>.key
```

Observe the bound user and the `Extracted_groups` log line.

## Retest — 2026-12-13

The audit observed:

- early `CN=root` → `root`
- late `CN=root` → `Anonymous`
- long-DN OU group output truncated

## Remediation

Parse the complete Subject DN without position-dependent truncation; reject overlong/ambiguous
values rather than silently binding a shorter or anonymous identity.
