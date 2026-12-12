#requires -Version 5.1
<#
.SYNOPSIS
    Read-only verifier for the Citrix Workspace App updater argument-injection fix.

.DESCRIPTION
    Checks the installed UpdaterService.dll version/hash and the 26.10 validation string.
    It does not connect to the named pipe and does not modify the registry.

.PARAMETER Root
    Citrix Workspace app installation root. Default: C:\Program Files\Citrix\ICA Client.
#>
[CmdletBinding()]
param(
    [string]$Root = "C:\Program Files\Citrix\ICA Client"
)

$ErrorActionPreference = "Stop"
$fixedHash = "07AAA1AF14B4152D1CEDF9E9B42F5D872566F501666A0CE40F4E0F5B647C2FC1"

$dll = Get-ChildItem -Path $Root -Filter "UpdaterService.dll" -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if (-not $dll) {
    Write-Host "UpdaterService.dll not found under $Root"
    exit 2
}

$hash = (Get-FileHash $dll.FullName -Algorithm SHA256).Hash
$version = $dll.VersionInfo.FileVersion

# The validation string is stored as UTF-16 in the managed assembly.
$text = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($dll.FullName))
$hasValidation = $text.Contains("One or more plugin IDs contain invalid characters")

Write-Host "Path:             $($dll.FullName)"
Write-Host "Version:          $version"
Write-Host "SHA256:           $hash"
Write-Host "Validation string: $(if ($hasValidation) { 'present' } else { 'absent' })"

if ($hash -ieq $fixedHash -and $hasValidation) {
    Write-Host "Result: fixed for the plugin-ID argument injection"
    exit 0
}

Write-Host "Result: not the known fixed 26.10.0.25 build (or validation absent)"
exit 1
