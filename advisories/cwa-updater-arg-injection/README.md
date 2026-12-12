# CWA-2026-UP1 — updater plugin-ID argument injection

**Fixed in:** Citrix Workspace app **26.10.0.31**, updater **26.10.0.25** (helper built **2026-10-26**)  
**Affected:** Citrix Workspace app 2603 / updater **26.3.20.31** and earlier  
**Severity:** 6.1 Medium — `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L`  
**Component:** `CWAUpdaterService` → `CitrixReceiverUpdater.exe` (LocalSystem)

## Summary

The SYSTEM updater concatenated attacker-supplied plugin IDs into an **unquoted** command line:

```csharp
string cmdLineArguments = " InstallSpecifiedPlugins:" + PluginIds;
LaunchAppWithAdminPrivilege(..., cmdLineArguments, ...);
```

A plugin ID containing a space and `/autoupdatecheck=disabled` became a separate updater argument. On 2603
this wrote `Enable=false` and `Banned=true` under
`HKLM\SOFTWARE\Citrix\ICA Client\AutoUpdate\Commandline Policy`, persistently disabling machine-wide
security auto-updates.

26.10.0.25 adds validation before joining the IDs:

```csharp
if (hashSet.Any(id => string.IsNullOrWhiteSpace(id) ||
    id.Any(c => c == ' ' || c == '/' || c == '\\' || char.IsControl(c))))
{
    return new InstallationMessage {
        MessageType = MessageType.InstallSpecifiedPluginsOnly,
        ExitCode = 2147483647u
    };
}
```

The original payload now returns `{"ExitCode":2147483647,"MessageType":12}` and writes no policy values.

## Important scope

**This does not fix the caller-authentication bypass.** The service still checks the on-disk image
signature of the connecting process, not the code running in it. An injected Citrix-signed process is
still accepted (`MessageType 11` returns `ExitCode 0`); only the specific argument-injection path is
blocked.

A working PoC is included at
[`poc/cwa-updater-disable`](../../poc/cwa-updater-disable/). It starts a Citrix-signed `PrefPanel.exe`,
injects `pipeclient.dll`, and sends `MessageType 12` with
`/autoupdatecheck=disabled`. **Running it also exercises the unfixed auth bypass (`CWA-2026-UP2`).**
Use a disposable lab endpoint.

A read-only verifier is also available for environments where the injector is not appropriate:
[`poc/check_cwa_updater_fix.ps1`](../../poc/check_cwa_updater_fix.ps1).

Other findings from the same assessment are not published as fixed:

- `ctxapdriver.sys` hard-coded AES key / missing caller authorization — **still reproduces in 26.10.0.4**
- `CWAUpdaterService` caller-authentication bypass — **still present**
- `aoservice.exe` pipe DoS — not retested
- `UpdaterService` pipe squatting — **fixed separately** in [CWA-2026-PS1](../cwa-pipe-squatting/README.md)

## PoC

Build the DLL:

```cmd
cd poc\cwa-updater-disable
build.cmd
```

Run the actual disable test (authorized lab only):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\poc\cwa-updater-disable\inject.ps1 -Acknowledge
```

Expected vulnerable result: `ExitCode 0`, `Enable=false`, `Banned=true`.  
Expected fixed result: `ExitCode 2147483647`, no registry values.

See the [PoC README](../../poc/cwa-updater-disable/README.md) for cleanup and the auth-bypass warning.

## Read-only fix verifier

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\poc\check_cwa_updater_fix.ps1
```

The verifier does not connect to the pipe or change registry values.

## Timeline

| Date | Event |
|---|---|
| 2026-10-22 | Reported to Citrix (2603.20) |
| 2026-10-26 | Fixed helper built (26.10.0.25) |
| 2026-10-27 | Citrix receipt acknowledgement |
| 2026-11-18 | Retest on 26.10.0.31: argument injection blocked |
| 2026-12-11 | Public advisory for the fixed argument injection |

No CVE or vendor credit was provided for this fix as of 2026-12-11.

## References

- [Updater fix timeline / 26.10 retest](https://github.com/kolbicz/citrix-advisories) — this advisory is a
  condensed version; the underlying assessment is retained privately.
