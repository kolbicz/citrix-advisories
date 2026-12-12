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

For that reason this repository does **not** publish a working injection PoC. The minimal verifier checks
whether the fixed `UpdaterService.dll` version/hash and validation string are present.

Other findings from the same assessment are not published:

- `ctxapdriver.sys` hard-coded AES key / missing caller authorization — **still reproduces in 26.10.0.4**
- `CWAUpdaterService` caller-authentication bypass — **still present**
- `aoservice.exe` pipe DoS — not retested

## Fix verifier

Run as a normal user on the endpoint:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\poc\check_cwa_updater_fix.ps1
```

Expected fixed output includes:

```text
UpdaterService.dll version: 26.10.0.25
SHA256: 07AAA1AF14B4152D1CEDF9E9B42F5D872566F501666A0CE40F4E0F5B647C2FC1
Validation string: present
Result: fixed for the plugin-ID argument injection
```

The verifier is read-only; it does not connect to the pipe or change registry values.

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
