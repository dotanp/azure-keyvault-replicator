BeforeDiscovery {
    Import-Module "$PSScriptRoot/../src/KeyVaultReplicator.psd1" -Force
}

Describe 'Key Vault migration safety and behavior' {
    InModuleScope KeyVaultReplicator {
        BeforeAll {
            $script:realVaultResolver = ${function:Get-KvVault}
            $script:realHttpTransport = ${function:Invoke-KvHttp}
            Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public sealed class KeyVaultTestHandler : HttpMessageHandler {
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden) {
            Content = new StringContent("{\"error\":{\"code\":\"Forbidden\",\"message\":\"SYNTHETIC-DO-NOT-LOG\",\"innererror\":{\"code\":\"ForbiddenByConnection\"}}}")
        });
    }
}
'@
            function New-TestSecret {
                param([string] $Name = 'latest', [string] $Value = 'SYNTHETIC-only-latest-value')
                return @{
                    id = "https://source.vault.azure.net/secrets/$Name/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    value = $Value; managed = $false
                    attributes = @{ enabled = $true; nbf = 10; exp = 20; created = 1; updated = 2 }
                    tags = @{ purpose = 'synthetic'; caseSensitive = 'AbC' }
                    contentType = 'text/plain'
                }
            }

            function New-TestContext {
                return @{
                    Source = @{ Uri = 'https://source.vault.azure.net'; Subscription = 'sub1'; Tenant = 'tenant' }
                    Destination = @{ Uri = 'https://destination.vault.azure.net'; Subscription = 'sub2'; Tenant = 'tenant' }
                    Apply = $true; Token = $null; Resource = 'https://vault.azure.net'
                }
            }

            $rsa = [Security.Cryptography.RSA]::Create(2048)
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                'CN=synthetic.local', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
                [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
            try {
                $script:pfx = [Convert]::ToBase64String($certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, ''))
                $script:publicCertificate = [Convert]::ToBase64String($certificate.RawData)
            }
            finally { $certificate.Dispose(); $rsa.Dispose() }
        }

        BeforeEach {
            $script:sourceData = @{ secrets = @{ latest = (New-TestSecret) }; certificates = @{}; keys = @{} }
            $script:targetData = @{ secrets = @{}; certificates = @{}; keys = @{} }
            $script:deletedData = @{ secrets = @{}; certificates = @{}; keys = @{} }
            $script:requests = [Collections.Generic.List[hashtable]]::new()
            $script:writeFailure = $false
            $script:readFailure = $false
            $script:throttle = 0
            $script:sourceLists = 0
            $script:drift = $false
            Mock Get-KvCloud { @{ Suffix = 'vault.azure.net'; Resource = 'https://vault.azure.net' } }
            Mock Get-KvVault {
                param($Id)
                $side = if ($Id -eq 'source-id') { 'source' } else { 'destination' }
                @{ Uri = "https://$side.vault.azure.net"; Subscription = $side; Tenant = 'tenant'; Id = $Id }
            }
            Mock Start-Sleep {}
            Mock Invoke-KvHttp {
                param($Context, $Method, $Uri, $Body)
                $source = $Uri.Host -eq ([uri] $Context.Source.Uri).Host
                $script:requests.Add(@{ Side = $(if ($source) { 'Source' } else { 'Destination' }); Method = $Method; Path = $Uri.AbsolutePath })
                if ($script:throttle -gt 0) {
                    $script:throttle--
                    return @{ Status = 429; Data = $null; RetryAfter = 0 }
                }
                $parts = $Uri.AbsolutePath.Trim('/').Split('/')
                $kind = $parts[0]
                $deleted = $kind.StartsWith('deleted')
                $kind = $kind -replace '^deleted', ''
                $data = if ($source) { $script:sourceData } elseif ($deleted) { $script:deletedData } else { $script:targetData }
                if ($Method -eq 'GET') {
                    if ($parts.Length -eq 1) {
                        if ($source -and $kind -eq 'certificates') {
                            $script:sourceLists++
                            if ($script:drift -and $script:sourceLists -gt 1) {
                                $script:sourceData.secrets.latest.attributes.updated = 99
                            }
                        }
                        $items = @(
                            foreach ($entry in $data[$kind].Values) {
                                $idKey = if ($kind -eq 'keys') { 'kid' } else { 'id' }
                                @{
                                    $idKey = $entry[$idKey]; attributes = $entry.attributes.Clone()
                                    managed = $entry['managed']; tags = $entry['tags']
                                }
                            }
                        )
                        return @{ Status = 200; Data = @{ value = $items }; RetryAfter = 0 }
                    }
                    $name = $parts[1]
                    if (-not $data[$kind].ContainsKey($name)) { return @{ Status = 404; Data = $null; RetryAfter = 0 } }
                    if ($parts.Length -eq 3 -and $parts[2] -eq 'versions') {
                        return @{ Status = 200; Data = @{ value = @(@{ id = $data[$kind][$name].id }) }; RetryAfter = 0 }
                    }
                    if ($source -and $script:readFailure) { throw 'SENSITIVE-RAW-ERROR-MUST-NOT-APPEAR' }
                    return @{ Status = 200; Data = $data[$kind][$name]; RetryAfter = 0 }
                }
                $name = $parts[1]
                $created = $Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
                $created.id = "https://destination.vault.azure.net/$kind/$name/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                if ($kind -eq 'certificates') {
                    $created.cer = $script:publicCertificate
                    $created.sid = "https://destination.vault.azure.net/secrets/$name/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    $created.attributes = $script:sourceData.certificates[$name].attributes.Clone()
                    $script:targetData.secrets[$name] = @{ id = $created.sid; value = $created.value; attributes = $created.attributes; managed = $true }
                }
                $script:targetData[$kind][$name] = $created
                if ($script:writeFailure) { return @{ Status = 503; Data = $null; RetryAfter = 0 } }
                return @{ Status = 200; Data = $created; RetryAfter = 0 }
            }
        }

        It 'previews without fetching values or writing anything' {
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/preview.json"
            $result.ExitCode | Should -Be 0
            $result.Items[0].Status | Should -Be 'Planned'
            @($script:requests | Where-Object { $_.Method -ne 'GET' -or $_.Path -eq '/secrets/latest' }).Count | Should -Be 0
        }

        It 'copies and verifies the latest secret and mutable metadata across subscriptions' {
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/apply.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.FatalReason | Should -BeNullOrEmpty
            $result.ExitCode | Should -Be 0
            $result.Items[0].Status | Should -Be 'Migrated'
            $result.Items[0].SourceVersion | Should -Be ('a' * 32)
            $script:targetData.secrets.latest.value | Should -BeExactly $script:sourceData.secrets.latest.value
            $script:targetData.secrets.latest.attributes.exp | Should -Be 20
            @($script:requests | Where-Object { $_.Side -eq 'Source' -and $_.Method -ne 'GET' }).Count | Should -Be 0
            Get-Content "$TestDrive/apply.json" -Raw | Should -Not -Match 'SYNTHETIC-only-latest-value|caseSensitive|Bearer'
        }

        It 'requires explicit exclusive-destination confirmation before apply' {
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/exclusive.json" -Apply
            $result.FatalReason | Should -Be 'DestinationExclusiveAccessConfirmationRequired'
            $script:requests.Count | Should -Be 0
        }

        It 'rejects the same vault without accessing Azure' {
            $result = Copy-KeyVaultContent source-id source-id "$TestDrive/same.json"
            $result.ExitCode | Should -Be 1
            $result.FatalReason | Should -Be 'SourceAndDestinationMustDiffer'
            Should -Invoke Get-KvCloud -Times 0
        }

        It 'skips disabled latest versions without reading any older value' {
            $script:sourceData.secrets.latest.attributes.enabled = $false
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/disabled.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.ExitCode | Should -Be 2
            $result.Items[0].Reason | Should -Be 'LatestVersionDisabled'
            @($script:requests | Where-Object { $_.Path -like '/secrets/latest*' }).Count | Should -Be 0
        }

        It 'skips <Kind> destination conflicts without reading source values' -ForEach @(
            @{ Kind = 'active' }, @{ Kind = 'soft-deleted' }
        ) {
            if ($Kind -eq 'active') { $script:targetData.secrets.latest = New-TestSecret }
            else { $script:deletedData.secrets.latest = New-TestSecret }
            $data = if ($Kind -eq 'active') { $script:targetData } else { $script:deletedData }
            $prefix = if ($Kind -eq 'active') { 'secrets' } else { 'deletedsecrets' }
            $data.secrets.latest.id = "https://destination.vault.azure.net/$prefix/latest"
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/$Kind.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.Items[0].Reason | Should -Be 'DestinationConflict'
            @($script:requests | Where-Object { $_.Side -eq 'Source' -and $_.Path -eq '/secrets/latest' }).Count | Should -Be 0
        }

        It 'does not repeat an ambiguous committed write' {
            $script:writeFailure = $true
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/uncertain.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.ExitCode | Should -Be 2
            $result.Items[0].Status | Should -Be 'Uncertain'
            $result.Items[0].DestinationPresent | Should -BeTrue
            @($script:requests | Where-Object Method -EQ PUT).Count | Should -Be 1
        }

        It 'retries throttled reads with bounded backoff' {
            $script:throttle = 1
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/throttle.json"
            $result.ExitCode | Should -Be 0
            Should -Invoke Start-Sleep -Times 1
        }

        It 'reports unreadable values without leaking raw exceptions or falling back' {
            $script:readFailure = $true
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/unreadable.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.ExitCode | Should -Be 2
            $result.Items[0].Reason | Should -Be 'UnexpectedFailure'
            Get-Content "$TestDrive/unreadable.json" -Raw | Should -Not -Match 'SENSITIVE-RAW-ERROR'
            @($script:requests | Where-Object Method -NE GET).Count | Should -Be 0
        }

        It 'reports source metadata drift' {
            $script:drift = $true
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/drift.json"
            $result.ExitCode | Should -Be 2
            $result.Drift.Count | Should -Be 1
        }

        It 'does not overwrite an existing report' {
            Set-Content "$TestDrive/existing.json" 'retain-me'
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/existing.json"
            $result.ExitCode | Should -Be 1
            $result.ReportWritten | Should -BeFalse
            Get-Content "$TestDrive/existing.json" | Should -Be 'retain-me'
        }

        It 'creates a report accessible only to the current user' {
            $path = "$TestDrive/restricted.json"
            $stream = Open-KvReport $path
            $stream.Dispose()
            if ($IsWindows) {
                $acl = [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($path))
                $acl.AreAccessRulesProtected | Should -BeTrue
                $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                $rules.Count | Should -Be 1
                $rules[0].IdentityReference | Should -Be ([Security.Principal.WindowsIdentity]::GetCurrent().User)
            }
            else {
                [int] [IO.File]::GetUnixFileMode($path) | Should -Be 384
            }
        }

        It 'imports an exportable certificate once, never its managed secret or key separately' {
            $script:sourceData.secrets.Clear()
            $cert = @{
                id = 'https://source.vault.azure.net/certificates/tls/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                sid = 'https://source.vault.azure.net/secrets/tls/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                cer = $script:publicCertificate; attributes = @{ enabled = $true }; tags = @{ purpose = 'test' }
                policy = @{ key_props = @{ exportable = $true; kty = 'RSA'; reuse_key = $false }
                    secret_props = @{ contentType = 'application/x-pkcs12' } }
            }
            $script:sourceData.certificates.tls = $cert
            $script:sourceData.secrets.tls = @{ id = $cert.sid; value = $script:pfx; attributes = @{ enabled = $true }; managed = $true }
            $script:sourceData.keys.tls = @{ kid = 'https://source.vault.azure.net/keys/tls/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; attributes = @{ enabled = $true }; managed = $true }
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/certificate.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.Items[0].Reason | Should -Be 'Verified' -Because ($script:requests.Path -join ', ')
            $result.ExitCode | Should -Be 0
            $result.Items.Count | Should -Be 1
            @($script:requests | Where-Object Method -EQ POST).Count | Should -Be 1
            @($script:requests | Where-Object Method -EQ PUT).Count | Should -Be 0
        }

        It 'reports standalone keys as unsupported without creating replacements' {
            $script:sourceData.secrets.Clear()
            $script:sourceData.keys.key1 = @{ kid = 'https://source.vault.azure.net/keys/key1/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; attributes = @{ enabled = $true }; managed = $false }
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/keys.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.ExitCode | Should -Be 2
            $result.Items[0].Reason | Should -Be 'StandaloneKeyNotExportable'
            @($script:requests | Where-Object Method -NE GET).Count | Should -Be 0
        }

        It 'skips a non-exportable certificate before reading its private-key bundle' {
            $script:sourceData.secrets.Clear()
            $script:sourceData.certificates.locked = @{
                id = 'https://source.vault.azure.net/certificates/locked/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                attributes = @{ enabled = $true }
                policy = @{ key_props = @{ exportable = $false; kty = 'RSA-HSM' } }
            }
            $result = Copy-KeyVaultContent source-id destination-id "$TestDrive/nonexportable.json" -Apply -ConfirmDestinationExclusiveAccess
            $result.ExitCode | Should -Be 2
            $result.Items[0].Reason | Should -Be 'CertificatePrivateKeyNotExportable'
            @($script:requests | Where-Object { $_.Method -ne 'GET' -or ($_.Side -eq 'Source' -and $_.Path -like '/secrets/*') }).Count | Should -Be 0
        }

        It 'rejects a public-only certificate bundle' {
            $bundle = @{ cer = $script:publicCertificate; policy = @{ secret_props = @{ contentType = 'application/x-pkcs12' } } }
            $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($script:publicCertificate))
            try {
                $secret = @{ value = [Convert]::ToBase64String($public.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, '')) }
                Test-KvCertificateBundle $bundle $secret | Should -BeFalse
            }
            finally { $public.Dispose() }
        }

        It 'blocks <Method> <Side> requests outside the write allowlist' -ForEach @(
            @{ Method = 'PUT'; Side = 'Source'; Path = '/secrets/new' }
            @{ Method = 'POST'; Side = 'Source'; Path = '/certificates/new/import' }
            @{ Method = 'DELETE'; Side = 'Destination'; Path = '/secrets/new' }
            @{ Method = 'POST'; Side = 'Destination'; Path = '/deletedsecrets/new/recover' }
            @{ Method = 'PUT'; Side = 'Destination'; Path = '/keys/new' }
        ) {
            $context = New-TestContext
            $uri = [uri] "$($context[$Side].Uri)$Path`?api-version=2025-07-01"
            { Assert-KvRequest $context $Side $Method $uri } | Should -Throw '*RequestOutsideAllowlist*'
        }

        It 'blocks a foreign continuation or backing-secret endpoint' {
            { Invoke-KvRequest -Context (New-TestContext) -Side Source -Path 'https://foreign.vault.azure.net/secrets?api-version=2025-07-01' } |
                Should -Throw '*RequestOutsideAllowlist*'
            Should -Invoke Invoke-KvHttp -Times 0
        }

        It 'handles paginated metadata without following repeated continuation links' {
            Mock Invoke-KvRequest {
                param($Path)
                @{ value = @(@{ id = 'first' }); nextLink = $Path }
            }
            { Get-KvList (New-TestContext) Source '/secrets?maxresults=25' } | Should -Throw '*RepeatedContinuationLink*'
        }

        It 'refreshes an expired token and keeps it out of CLI arguments' {
            $context = New-TestContext
            $context.Token = @{ Value = 'old'; Expires = 1 }
            Mock Invoke-AzJson {
                @{ accessToken = 'synthetic-token'; expires_on = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeSeconds()
                    tenant = 'tenant'; tokenType = 'Bearer' }
            }
            Get-KvToken $context | Should -Be 'synthetic-token'
            Get-KvToken $context | Should -Be 'synthetic-token'
            Should -Invoke Invoke-AzJson -Times 1 -ParameterFilter { $Arguments -notcontains 'synthetic-token' }
        }

        It 'resolves ARM IDs using supported name/group/subscription CLI arguments' {
            $id = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/test-rg/providers/Microsoft.KeyVault/vaults/source'
            Mock Invoke-AzJson {
                @{
                    id = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/test-rg/providers/Microsoft.KeyVault/vaults/source'
                    properties = @{ vaultUri = 'https://source.vault.azure.net/'; tenantId = 'tenant' }
                }
            }

            $resolved = & $script:realVaultResolver $id @{ Suffix = 'vault.azure.net' }
            $resolved.Uri | Should -Be 'https://source.vault.azure.net'
            Should -Invoke Invoke-AzJson -Times 1 -ParameterFilter {
                $Arguments -contains '--name' -and $Arguments -contains '--resource-group' -and
                $Arguments -contains '--subscription' -and $Arguments -notcontains '--id'
            }
        }

        It 'reports private-network rejection without exposing the service error body' {
            $context = New-TestContext
            $context.Client = [Net.Http.HttpClient]::new([KeyVaultTestHandler]::new())
            Mock Get-KvToken { 'synthetic-token' }
            try {
                $response = & $script:realHttpTransport $context GET ([uri] 'https://source.vault.azure.net/secrets') $null
                $response.FailureCode | Should -Be 'KeyVaultForbiddenByConnection'
                $response.Status | Should -Be 403
                $response | ConvertTo-Json | Should -Not -Match 'SYNTHETIC-DO-NOT-LOG|synthetic-token'
            }
            finally { $context.Client.Dispose() }
        }
    }
}
