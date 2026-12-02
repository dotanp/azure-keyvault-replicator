#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $SourceVaultId,
    [Parameter(Mandatory)][string] $DestinationVaultId,
    [Parameter(Mandatory)][string] $ReportPath,
    [switch] $Apply,
    [switch] $ConfirmDestinationExclusiveAccess
)

$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot/src/KeyVaultReplicator.psd1" -Force
$result = Copy-KeyVaultContent @PSBoundParameters
Write-Output "Mode: $($result.Mode); exit code: $($result.ExitCode)"
foreach ($group in @($result.Items | Group-Object Status)) {
    Write-Output "$($group.Name): $($group.Count)"
}
foreach ($notice in $result.Notices) {
    Write-Warning $notice
}
if ($result.FatalReason) { Write-Warning "Fatal failure: $($result.FatalReason)" }
if ($result.ReportWritten) { Write-Output "Report: $([IO.Path]::GetFullPath($ReportPath))" }
else { Write-Warning 'The report could not be written. Use a new path in an existing writable directory.' }
exit $result.ExitCode
