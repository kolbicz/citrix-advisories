# CWA-2026-PS1 — UpdaterService pipe squatting

**Fixed in:** Citrix Workspace app **26.10.0.31** (updater **26.10.0.25**), via a new pipe DACL  
**Affected:** Workspace App 2603 / updater **26.3.20.31** and earlier  
**Severity:** Low (design weakness; no CVSS assigned)  
**CWE:** CWE-284 (improper access control)

## Summary

The `CWAUpdaterService` named pipe DACL granted Authenticated Users both read/write and
`FILE_CREATE_PIPE_INSTANCE` (`CreateNewInstance`). A local user could therefore host additional server
instances of:

```text
\\.\pipe\UpdaterServicePipe-800fad42-1d0f-4f66-8e18-8a0938cdc721
```

and answer genuine Citrix clients, enabling impersonation/relay of the updater protocol.

This is separate from the service-side caller-authentication bypass (`CWA-2026-UP2`): squatting targets the
client side and does not require injecting into a Citrix process.

## Fixed behavior

26.10 changes the pipe DACL to remove `FILE_CREATE_PIPE_INSTANCE` for Authenticated Users. A second server
instance is denied with access denied; the legitimate service instance is unaffected.

The change is undocumented in the 2610 release notes and has no CVE/credit as of 2026-12-11.

## PoC

[`poc/cwa-pipe-squat.ps1`](../../poc/cwa-pipe-squat.ps1) first verifies the service pipe is running, then
attempts one extra server instance.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\poc\cwa-pipe-squat.ps1 -Acknowledge
```

- **Vulnerable:** `SQUAT_OK: second server instance created`
- **Fixed:** `SQUAT_DENIED: ...`
- **Service not running:** `SERVICE_PIPE_NOT_FOUND`

The extra instance is closed immediately. No admin rights are required.

## Remediation

Remove `FILE_CREATE_PIPE_INSTANCE` from unprivileged principals, keep the pipe DACL to SYSTEM plus the
service identity, and validate the client/server identity at the protocol layer.
