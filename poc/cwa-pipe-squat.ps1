#requires -Version 5.1
<#
.SYNOPSIS
    Minimal test for UpdaterService pipe squatting (CWA-2026-PS1).

.DESCRIPTION
    Checks that the CWAUpdaterService pipe is running, then attempts to create a
    second server instance of the same pipe. Before the 26.10 DACL fix,
    Authenticated Users had FILE_CREATE_PIPE_INSTANCE, so the second instance
    succeeded. The fixed DACL denies it.

    No admin rights required. The extra instance is closed immediately.

.PARAMETER Acknowledge
    Required confirmation that you are authorized to test the endpoint.
#>
[CmdletBinding()]
param(
    [string]$PipeName = "UpdaterServicePipe-800fad42-1d0f-4f66-8e18-8a0938cdc721",
    [switch]$Acknowledge
)

$ErrorActionPreference = "Stop"

if (-not $Acknowledge) {
    Write-Warning "This attempts to create a second instance of the Citrix updater pipe."
    Write-Host "Use only on a disposable lab endpoint you own or are authorized to test."
    Write-Host "Re-run with -Acknowledge to continue."
    exit 3
}

# Make sure the service pipe exists; otherwise a new pipe would always succeed.
$client = [System.IO.Pipes.NamedPipeClientStream]::new(
    ".", $PipeName,
    [System.IO.Pipes.PipeDirection]::InOut,
    [System.IO.Pipes.PipeOptions]::Asynchronous)
try {
    $client.Connect(1500)
} catch {
    Write-Host "SERVICE_PIPE_NOT_FOUND: $($_.Exception.Message)"
    Write-Host "Start CWAUpdaterService and retry."
    exit 3
} finally {
    $client.Dispose()
}

try {
    $server = [System.IO.Pipes.NamedPipeServerStream]::new(
        $PipeName,
        [System.IO.Pipes.PipeDirection]::InOut,
        2,
        [System.IO.Pipes.PipeTransmissionMode]::Message,
        [System.IO.Pipes.PipeOptions]::Asynchronous)
    Write-Host "SQUAT_OK: second server instance created"
    $server.Dispose()
    exit 0
} catch [UnauthorizedAccessException] {
    Write-Host "SQUAT_DENIED: $($_.Exception.Message)"
    exit 2
} catch {
    Write-Host "SQUAT_DENIED: $($_.Exception.Message)"
    exit 2
}
