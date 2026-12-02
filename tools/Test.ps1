#requires -Version 7.4
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$requirements = Import-PowerShellDataFile "$PSScriptRoot/RequiredModules.psd1"
foreach ($name in $requirements.Keys) {
    Import-Module $name -RequiredVersion $requirements[$name] -ErrorAction Stop
}
$issues = @(
    foreach ($path in @('Copy-KeyVaultContent.ps1', 'src', 'tests', 'tools')) {
        Invoke-ScriptAnalyzer -Path (Join-Path $root $path) -Recurse -Severity Warning, Error -ExcludeRule PSUseShouldProcessForStateChangingFunctions
    }
)
if ($issues.Count) {
    $issues | Format-Table -AutoSize
    throw 'Static analysis failed.'
}
$result = Invoke-Pester -Path "$root/tests" -Output Detailed -PassThru
if ($result.FailedCount -or $result.Result -ne 'Passed') {
    throw 'Tests failed.'
}
