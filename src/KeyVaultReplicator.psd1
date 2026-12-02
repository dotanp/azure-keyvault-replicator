@{
    RootModule = 'KeyVaultReplicator.psm1'
    ModuleVersion = '0.1.0'
    GUID = 'be6b9bca-0529-4df5-b8e8-dc782b53ab49'
    Author = 'dotanp'
    Description = 'Read-only-source, latest-only, best-effort Azure Key Vault migration.'
    PowerShellVersion = '7.4'
    FunctionsToExport = @('Copy-KeyVaultContent')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
}
