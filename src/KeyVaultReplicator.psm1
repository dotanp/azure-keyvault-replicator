Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:ApiVersion = '2025-07-01'

function Stop-KvFailure {
    param([string] $Code)
    $failure = [InvalidOperationException]::new($Code)
    $failure.Data['SafeCode'] = $Code
    throw $failure
}

function Get-KvFailureCode {
    param([System.Management.Automation.ErrorRecord] $Record)
    if ($Record.Exception.Data.Contains('SafeCode')) {
        return [string] $Record.Exception.Data['SafeCode']
    }
    return 'UnexpectedFailure'
}

function Invoke-AzJson {
    param([string[]] $Arguments)
    try {
        $raw = & az @Arguments --only-show-errors --output json 2>&1
        if ($LASTEXITCODE -ne 0) { Stop-KvFailure 'AzureCliFailed_CheckLoginAndPermissions' }
        return ($raw -join "`n" | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
    }
    catch {
        Stop-KvFailure 'AzureCliFailed_CheckLoginAndPermissions'
    }
    finally { $raw = $null }
}

function Get-KvCloud {
    $cloud = Invoke-AzJson @('cloud', 'show')
    $suffixes = @{
        AzureCloud = 'vault.azure.net'
        AzureUSGovernment = 'vault.usgovcloudapi.net'
        AzureChinaCloud = 'vault.azure.cn'
    }
    if (-not $suffixes.ContainsKey([string] $cloud['name'])) { Stop-KvFailure 'UnsupportedAzureCloud' }
    $suffix = $suffixes[$cloud['name']]
    if ($cloud['suffixes']['keyvaultDns'].TrimStart('.') -ne $suffix) {
        Stop-KvFailure 'UnexpectedCloudEndpoint'
    }
    return @{ Suffix = $suffix; Resource = "https://$suffix" }
}

function Get-KvVault {
    param([string] $Id, [hashtable] $Cloud)
    if ($Id -notmatch '^/subscriptions/([0-9a-f-]{36})/resourceGroups/([^/]+)/providers/Microsoft\.KeyVault/vaults/([a-z0-9-]{3,24})$') {
        Stop-KvFailure 'InvalidVaultResourceId'
    }
    $subscription = $Matches[1]
    $resourceGroup = $Matches[2]
    $name = $Matches[3]
    $vault = Invoke-AzJson @('keyvault', 'show', '--name', $name, '--resource-group', $resourceGroup, '--subscription', $subscription)
    $uri = [uri] $vault['properties']['vaultUri']
    if ($uri.Scheme -ne 'https' -or -not $uri.IsDefaultPort -or $uri.UserInfo -or
        $uri.Host -ne "$name.$($Cloud.Suffix)" -or $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or
        $vault['id'].TrimEnd('/') -ne $Id -or -not $vault['properties']['tenantId']) {
        Stop-KvFailure 'InvalidResolvedVault'
    }
    return @{
        Id = $Id
        Subscription = $subscription
        Tenant = [string] $vault['properties']['tenantId']
        Uri = $uri.GetLeftPart([UriPartial]::Authority)
    }
}

function Get-KvToken {
    param([hashtable] $Context)
    if (-not $Context.Token -or $Context.Token.Expires -lt [DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeSeconds()) {
        $token = Invoke-AzJson @('account', 'get-access-token', '--subscription', $Context.Source.Subscription,
            '--resource', $Context.Resource)
        if (-not $token['accessToken'] -or -not $token['expires_on'] -or
            $token['tenant'] -ne $Context.Source.Tenant -or $token['tokenType'] -ne 'Bearer') {
            Stop-KvFailure 'InvalidAccessToken'
        }
        $Context.Token = @{ Value = $token['accessToken']; Expires = [long] $token['expires_on'] }
    }
    return $Context.Token.Value
}

function Assert-KvRequest {
    param([hashtable] $Context, [string] $Side, [string] $Method, [uri] $Uri)
    $vault = $Context[$Side]
    if ($Side -notin @('Source', 'Destination') -or -not $Uri.IsAbsoluteUri -or
        $Uri.Scheme -ne 'https' -or -not $Uri.IsDefaultPort -or $Uri.UserInfo -or $Uri.Fragment -or
        $Uri.GetLeftPart([UriPartial]::Authority) -ne $vault.Uri -or $Uri.AbsolutePath.Contains('%')) {
        Stop-KvFailure 'RequestOutsideAllowlist_Endpoint'
    }
    if ($Uri.Query -notmatch '^\?api-version=2025-07-01(?:&maxresults=25)?(?:&include-managed=true)?(?:&skiptoken=[A-Za-z0-9_.~=-]+)?$') {
        $query = [System.Web.HttpUtility]::ParseQueryString($Uri.Query)
        if ($query['api-version'] -ne $script:ApiVersion -or
            @($query.AllKeys | Where-Object { $_ -notin @('api-version', 'maxresults', 'include-managed', 'skiptoken') }).Count) {
            Stop-KvFailure 'RequestOutsideAllowlist_Query'
        }
    }
    $path = $Uri.AbsolutePath
    if ($Method -eq 'GET' -and $path -match '^/(secrets|keys|certificates|deletedsecrets|deletedkeys|deletedcertificates)(/[a-zA-Z0-9-]+(/[a-zA-Z0-9-]+)?)?$') {
        return
    }
    if ($Side -eq 'Destination' -and $Context.Apply -and
        (($Method -eq 'PUT' -and $path -match '^/secrets/[a-zA-Z0-9-]+$') -or
         ($Method -eq 'POST' -and $path -match '^/certificates/[a-zA-Z0-9-]+/import$'))) {
        return
    }
    Stop-KvFailure 'RequestOutsideAllowlist_MethodOrPath'
}

function Invoke-KvHttp {
    param(
        [hashtable] $Context, [string] $Method, [uri] $Uri,
        [AllowNull()][hashtable] $Body
    )
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), $Uri)
    $response = $null
    $bytes = $null
    try {
        $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', (Get-KvToken $Context))
        if ($null -ne $Body) {
            $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 30 -Compress))
            $request.Content = [Net.Http.ByteArrayContent]::new($bytes)
            $request.Content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/json')
        }
        $response = $Context.Client.SendAsync($request).GetAwaiter().GetResult()
        $status = [int] $response.StatusCode
        $data = $null
        $failureCode = $null
        if ($status -ge 200 -and $status -lt 300) {
            try {
                $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $data = ConvertFrom-Json -InputObject $text -AsHashtable -ErrorAction Stop
            }
            catch { Stop-KvFailure 'InvalidServiceResponse' }
            finally { $text = $null }
        }
        elseif ($status -eq 403) {
            try {
                $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $errorData = ConvertFrom-Json -InputObject $text -AsHashtable -ErrorAction Stop
                $inner = $errorData['error']['innererror']
                if ($inner -and $inner['code'] -in @('ForbiddenByConnection', 'ForbiddenByFirewall', 'ForbiddenByRbac')) {
                    $failureCode = "KeyVault$($inner['code'])"
                }
            }
            catch { $failureCode = 'KeyVaultHttp403_UnparseableError' }
            finally { $text = $null; $errorData = $null }
        }
        $delay = 0
        if ($response.Headers.RetryAfter) {
            if ($response.Headers.RetryAfter.Delta) { $delay = $response.Headers.RetryAfter.Delta.TotalSeconds }
            elseif ($response.Headers.RetryAfter.Date) {
                $delay = ($response.Headers.RetryAfter.Date - [DateTimeOffset]::UtcNow).TotalSeconds
            }
        }
        return @{ Status = $status; Data = $data; RetryAfter = [Math]::Max(0, $delay); FailureCode = $failureCode }
    }
    catch {
        if ($_.Exception.Data.Contains('SafeCode')) { throw }
        Stop-KvFailure 'TransportFailure'
    }
    finally {
        if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
        if ($response) { $response.Dispose() }
        $request.Dispose()
    }
}

function Invoke-KvRequest {
    param(
        [hashtable] $Context, [string] $Side, [string] $Method = 'GET',
        [string] $Path, [AllowNull()][hashtable] $Body, [switch] $AllowNotFound
    )
    $uri = if ($Path.StartsWith('https://')) {
        if (([uri] $Path).Query) { [uri] $Path }
        else { [uri] "${Path}?api-version=$script:ApiVersion" }
    } else {
        [uri] "$($Context[$Side].Uri)$Path$(if ($Path.Contains('?')) { '&' } else { '?' })api-version=$script:ApiVersion"
    }
    Assert-KvRequest $Context $Side $Method $uri
    for ($attempt = 0; $attempt -lt 4; $attempt++) {
        $response = Invoke-KvHttp $Context $Method $uri $Body
        if ($response.Status -ge 200 -and $response.Status -lt 300) { return $response.Data }
        if ($response.Status -eq 404 -and $AllowNotFound) { return $null }
        if ($response.Status -eq 401 -and $attempt -eq 0) {
            $Context.Token = $null
            continue
        }
        $retryable = $response.Status -eq 429 -or ($Method -eq 'GET' -and $response.Status -in @(408, 500, 502, 503, 504))
        if ($retryable -and $attempt -lt 3) {
            $delay = [Math]::Max([Math]::Pow(2, $attempt), $response.RetryAfter)
            if ($delay -gt 60) { Stop-KvFailure 'RetryAfterExceedsBudget' }
            Start-Sleep -Milliseconds ([int] ($delay * 1000) + (Get-Random -Minimum 0 -Maximum 250))
            continue
        }
        if ($response['FailureCode']) { Stop-KvFailure $response['FailureCode'] }
        Stop-KvFailure "KeyVaultHttp$($response.Status)"
    }
    Stop-KvFailure 'RetryBudgetExceeded'
}

function Get-KvList {
    param([hashtable] $Context, [string] $Side, [string] $Path)
    $items = [Collections.Generic.List[hashtable]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new()
    do {
        if (-not $seen.Add($Path)) { Stop-KvFailure 'RepeatedContinuationLink' }
        $page = Invoke-KvRequest -Context $Context -Side $Side -Path $Path
        if (-not $page.ContainsKey('value')) { Stop-KvFailure 'InvalidInventoryResponse' }
        foreach ($item in $page['value']) { $items.Add($item) }
        $Path = $page['nextLink']
    } while ($Path)
    return $items.ToArray()
}

function Get-KvObjectName {
    param([hashtable] $Context, [string] $Side, [hashtable] $Item)
    $id = if ($Item['id']) { $Item['id'] } else { $Item['kid'] }
    if (-not $id) { Stop-KvFailure 'MissingObjectId' }
    $uri = [uri] $id
    Assert-KvRequest $Context $Side 'GET' ([uri] "$($uri.GetLeftPart([UriPartial]::Path))?api-version=$script:ApiVersion")
    $parts = $uri.AbsolutePath.Trim('/').Split('/')
    if ($parts.Length -lt 2) { Stop-KvFailure 'InvalidObjectId' }
    return $parts[1]
}

function Get-KvInventory {
    param([hashtable] $Context, [string] $Side, [switch] $IncludeDeleted)
    $inventory = @{}
    foreach ($type in @('certificates', 'secrets', 'keys')) {
        $query = if ($type -in @('secrets', 'keys')) { '?maxresults=25&include-managed=true' } else { '?maxresults=25' }
        $inventory[$type] = @(Get-KvList $Context $Side "/$type$query")
        if ($IncludeDeleted) { $inventory["deleted$type"] = @(Get-KvList $Context $Side "/deleted$type`?maxresults=25") }
    }
    return $inventory
}

function Test-KvConflict {
    param([hashtable] $Context, [string] $Type, [string] $Name)
    $types = if ($Type -eq 'certificates') { @('certificates', 'secrets', 'keys') } else { @($Type) }
    foreach ($kind in $types) {
        foreach ($prefix in @('', 'deleted')) {
            $item = Invoke-KvRequest -Context $Context -Side Destination -Path "/$prefix$kind/$Name" -AllowNotFound
            if ($null -ne $item) { return $true }
        }
    }
    return $false
}

function Get-KvWritableAttribute {
    param([hashtable] $Bundle)
    $attributes = @{}
    foreach ($key in @('enabled', 'nbf', 'exp')) {
        if ($Bundle['attributes'].ContainsKey($key) -and $null -ne $Bundle['attributes'][$key]) {
            $attributes[$key] = $Bundle['attributes'][$key]
        }
    }
    return $attributes
}

function Test-KvAttributeMatch {
    param([hashtable] $Expected, [hashtable] $Actual, [switch] $Certificate)
    foreach ($key in @('enabled', 'nbf', 'exp')) {
        if ($Expected['attributes'].ContainsKey($key) -and
            $null -ne $Expected['attributes'][$key] -and
            $Expected['attributes'][$key] -cne $Actual['attributes'][$key]) { return $false }
    }
    $expectedTags = if ($Expected['tags']) { $Expected['tags'] } else { @{} }
    $actualTags = if ($Actual['tags']) { $Actual['tags'] } else { @{} }
    if ($expectedTags.Count -ne $actualTags.Count) { return $false }
    foreach ($key in $expectedTags.Keys) {
        if (-not $actualTags.ContainsKey($key) -or $expectedTags[$key] -cne $actualTags[$key]) { return $false }
    }
    if (-not $Certificate -and $Expected['contentType'] -cne $Actual['contentType']) { return $false }
    return $true
}

function Test-KvSecretValue {
    param([string] $Expected, [string] $Actual)
    $left = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Expected))
    $right = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Actual))
    try { return [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($left, $right) }
    finally {
        [Array]::Clear($left, 0, $left.Length)
        [Array]::Clear($right, 0, $right.Length)
    }
}

function Test-KvCertificateBundle {
    param([hashtable] $Certificate, [hashtable] $Secret)
    $contentType = $Certificate['policy']['secret_props']['contentType']
    $bytes = $null
    try {
        if ($contentType -eq 'application/x-pkcs12') {
            Add-Type -AssemblyName System.Security.Cryptography.Pkcs
            $bytes = [Convert]::FromBase64String($Secret['value'])
            $read = 0
            $info = [Security.Cryptography.Pkcs.Pkcs12Info]::Decode([ReadOnlyMemory[byte]]::new($bytes), [ref] $read)
            if ($read -ne $bytes.Length) { return $false }
            if ($info.IntegrityMode -eq 'Password' -and -not $info.VerifyMac([string]::Empty)) { return $false }
            $privateKey = $false
            $matchingCertificate = $false
            foreach ($contents in $info.AuthenticatedSafe) {
                if ($contents.ConfidentialityMode -eq 'Password') { $contents.Decrypt([string]::Empty) }
                foreach ($bag in $contents.GetBags()) {
                    if ($bag -is [Security.Cryptography.Pkcs.Pkcs12KeyBag] -or
                        $bag -is [Security.Cryptography.Pkcs.Pkcs12ShroudedKeyBag]) { $privateKey = $true }
                    if ($bag -is [Security.Cryptography.Pkcs.Pkcs12CertBag] -and $bag.IsX509Certificate) {
                        $cert = $bag.GetCertificate()
                        try {
                            if ([Convert]::ToBase64String($cert.RawData) -ceq $Certificate['cer']) { $matchingCertificate = $true }
                        }
                        finally { $cert.Dispose() }
                    }
                }
            }
            return $privateKey -and $matchingCertificate
        }
        elseif ($contentType -eq 'application/x-pem-file') {
            if (-not $Secret['value'].Contains('-----BEGIN PRIVATE KEY-----')) { return $false }
            $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($Secret['value'])
            try { return [Convert]::ToBase64String($cert.RawData) -ceq $Certificate['cer'] }
            finally { $cert.Dispose() }
        }
        else { Stop-KvFailure 'UnsupportedCertificateFormat' }
    }
    catch {
        if ($_.Exception.Data.Contains('SafeCode')) { throw }
        Stop-KvFailure 'InvalidOrUnsupportedPrivateKeyBundle'
    }
    finally {
        if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}

function Copy-KvItem {
    param([hashtable] $Context, [string] $Type, [string] $Name, [hashtable] $Result)
    if (Test-KvConflict $Context $Type $Name) {
        $Result.Status = 'Skipped'
        $Result.Reason = 'DestinationConflict'
        return
    }
    $bundle = Invoke-KvRequest -Context $Context -Side Source -Path "/$Type/$Name"
    $Result.SourceVersion = ([uri] $bundle['id']).Segments[-1]
    if ($bundle['attributes']['enabled'] -eq $false) {
        $Result.Status = 'Skipped'
        $Result.Reason = 'LatestVersionDisabled'
        return
    }
    $body = $null
    $secret = $null
    $actual = $null
    $actualSecret = $null
    try {
        if ($Type -eq 'secrets') {
            if ($bundle['managed']) { Stop-KvFailure 'ManagedSecretNotStandalone' }
            if (-not $bundle.ContainsKey('value')) { Stop-KvFailure 'MissingSecretValue' }
            $body = @{ value = $bundle['value']; attributes = (Get-KvWritableAttribute $bundle) }
            foreach ($key in @('tags', 'contentType')) {
                if ($null -ne $bundle[$key]) { $body[$key] = $bundle[$key] }
            }
            $method = 'PUT'
            $path = "/secrets/$Name"
        }
        else {
            $policy = $bundle['policy']
            if ($policy['key_props']['exportable'] -ne $true -or $policy['key_props']['kty'] -notin @('RSA', 'EC')) {
                $Result.Status = 'Unsupported'
                $Result.Reason = 'CertificatePrivateKeyNotExportable'
                return
            }
            $sid = [uri] $bundle['sid']
            Assert-KvRequest $Context Source GET ([uri] "$($sid.GetLeftPart([UriPartial]::Path))?api-version=$script:ApiVersion")
            if ($sid.AbsolutePath -notmatch "^/secrets/$Name/[a-zA-Z0-9-]+$") { Stop-KvFailure 'InvalidBackingSecretId' }
            $secret = Invoke-KvRequest -Context $Context -Side Source -Path $sid.GetLeftPart([UriPartial]::Path)
            if (-not (Test-KvCertificateBundle $bundle $secret)) { Stop-KvFailure 'CertificatePrivateKeyMissing' }
            $value = $secret['value']
            if ($policy['secret_props']['contentType'] -eq 'application/x-pem-file') {
                $value = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($value))
            }
            $body = @{
                value = $value
                attributes = @{ enabled = $bundle['attributes']['enabled'] }
                policy = @{
                    key_props = $policy['key_props']
                    secret_props = $policy['secret_props']
                    issuer = @{ name = 'Unknown' }
                    lifetime_actions = @()
                }
            }
            if ($bundle['tags']) { $body['tags'] = $bundle['tags'] }
            if ($bundle.ContainsKey('preserveCertOrder')) { $body['preserveCertOrder'] = $bundle['preserveCertOrder'] }
            $method = 'POST'
            $path = "/certificates/$Name/import"
        }
        if (Test-KvConflict $Context $Type $Name) {
            $Result.Status = 'Skipped'
            $Result.Reason = 'DestinationConflict'
            return
        }
        try {
            $created = Invoke-KvRequest -Context $Context -Side Destination -Method $method -Path $path -Body $body
            $Result.DestinationVersion = ([uri] $created['id']).Segments[-1]
        }
        catch {
            $Result.Status = 'Uncertain'
            $Result.Reason = Get-KvFailureCode $_
            # A lost response can conceal a committed write. Reconcile but never repeat it.
            $present = Invoke-KvRequest -Context $Context -Side Destination -Path "/$Type/$Name" -AllowNotFound
            $Result.DestinationPresent = $null -ne $present
            return
        }
        $actual = Invoke-KvRequest -Context $Context -Side Destination -Path "/$Type/$Name/$($Result.DestinationVersion)"
        if (-not (Test-KvAttributeMatch $bundle $actual -Certificate:($Type -eq 'certificates'))) {
            Stop-KvFailure 'MetadataVerificationFailed'
        }
        if ($Type -eq 'secrets') {
            if (-not (Test-KvSecretValue $bundle['value'] $actual['value'])) { Stop-KvFailure 'ValueVerificationFailed' }
        }
        else {
            if ($bundle['cer'] -cne $actual['cer']) { Stop-KvFailure 'CertificateVerificationFailed' }
            $actualSid = [uri] $actual['sid']
            if ($actualSid.AbsolutePath -notmatch "^/secrets/$Name/[a-zA-Z0-9-]+$") { Stop-KvFailure 'InvalidBackingSecretId' }
            $actualSecret = Invoke-KvRequest -Context $Context -Side Destination -Path $actualSid.GetLeftPart([UriPartial]::Path)
            if (-not (Test-KvCertificateBundle $actual $actualSecret)) { Stop-KvFailure 'PrivateKeyVerificationFailed' }
        }
        $versions = @(Get-KvList $Context Destination "/$Type/$Name/versions?maxresults=25")
        if ($versions.Count -ne 1) { Stop-KvFailure 'ConcurrentDestinationWriteDetected' }
        $Result.Status = 'Migrated'
        $Result.Reason = 'Verified'
    }
    finally { $bundle = $null; $body = $null; $secret = $null; $actual = $null; $actualSecret = $null; $value = $null }
}

function Write-KvReport {
    param([IO.FileStream] $Stream, [hashtable] $Report)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Report | ConvertTo-Json -Depth 12))
    try {
        $Stream.SetLength(0)
        $Stream.Write($bytes, 0, $bytes.Length)
        $Stream.Flush($true)
    }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Open-KvReport {
    param([string] $Path)
    if ($IsWindows) {
        try {
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl.SetOwner($sid)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
            return [IO.FileSystemAclExtensions]::Create(
                [IO.FileInfo]::new([IO.Path]::GetFullPath($Path)), [IO.FileMode]::CreateNew,
                [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None,
                4096, [IO.FileOptions]::None, $acl)
        }
        catch { Stop-KvFailure 'ReportPermissionsFailed' }
    }
    $options = [IO.FileStreamOptions]::new()
    $options.Mode = [IO.FileMode]::CreateNew
    $options.Access = [IO.FileAccess]::Write
    $options.Share = [IO.FileShare]::None
    $options.UnixCreateMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite
    return [IO.FileStream]::new([IO.Path]::GetFullPath($Path), $options)
}

function Copy-KeyVaultContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $SourceVaultId,
        [Parameter(Mandatory)][string] $DestinationVaultId,
        [Parameter(Mandatory)][string] $ReportPath,
        [switch] $Apply,
        [switch] $ConfirmDestinationExclusiveAccess
    )
    $report = @{
        SchemaVersion = 1; Mode = $(if ($Apply) { 'Apply' } else { 'Preview' })
        StartedUtc = [DateTimeOffset]::UtcNow.ToString('o'); FinishedUtc = $null
        ExitCode = 1; FatalReason = $null; ReportWritten = $false
        Items = [Collections.Generic.List[hashtable]]::new()
        Drift = [Collections.Generic.List[hashtable]]::new()
        Notices = @(
            'Permissions were NOT copied or changed. Objects inherit existing destination access.'
            'Best effort, latest only: standalone keys and non-exportable certificates cannot be copied.'
            'Older versions, original IDs/timestamps, deleted objects, vault/network configuration, issuers, contacts and renewal/rotation settings are not copied.'
            'No reusable backup is produced. No source changes or delete/purge/recover operations are performed.'
        )
    }
    $stream = $null
    $context = $null
    $handler = $null
    try {
        $stream = Open-KvReport $ReportPath
        $report.ReportWritten = $true
        Write-KvReport $stream $report
        if ($Apply -and -not $ConfirmDestinationExclusiveAccess) { Stop-KvFailure 'DestinationExclusiveAccessConfirmationRequired' }
        if ($SourceVaultId.TrimEnd('/') -eq $DestinationVaultId.TrimEnd('/')) { Stop-KvFailure 'SourceAndDestinationMustDiffer' }
        $cloud = Get-KvCloud
        $source = Get-KvVault $SourceVaultId $cloud
        $destination = Get-KvVault $DestinationVaultId $cloud
        if ($source.Tenant -ne $destination.Tenant) { Stop-KvFailure 'VaultTenantsMustMatch' }
        $handler = [Net.Http.SocketsHttpHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.PooledConnectionLifetime = [TimeSpan]::FromMinutes(5)
        $context = @{
            Source = $source; Destination = $destination; Resource = $cloud.Resource; Token = $null
            Apply = [bool] $Apply; Client = [Net.Http.HttpClient]::new($handler)
        }
        $context.Client.Timeout = [TimeSpan]::FromSeconds(60)
        $before = Get-KvInventory $context Source
        $target = Get-KvInventory $context Destination -IncludeDeleted
        $certificateNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($item in $before.certificates) { [void] $certificateNames.Add((Get-KvObjectName $context Source $item)) }
        foreach ($type in @('certificates', 'secrets', 'keys')) {
            foreach ($item in $before[$type]) {
                $name = Get-KvObjectName $context Source $item
                if ($type -ne 'certificates' -and $item['managed'] -and $certificateNames.Contains($name)) { continue }
                $result = @{
                    Type = $type; Name = $name; Status = 'Failed'; Reason = 'NotProcessed'
                    SourceVersion = $null; DestinationVersion = $null
                }
                $report.Items.Add($result)
                try {
                    if ($type -eq 'keys' -or $item['managed']) {
                        $result.Status = 'Unsupported'
                        $result.Reason = if ($item['managed']) { 'OrphanedManagedObject' } else { 'StandaloneKeyNotExportable' }
                    }
                    elseif ($item['attributes']['enabled'] -eq $false) {
                        $result.Status = 'Skipped'; $result.Reason = 'LatestVersionDisabled'
                    }
                    else {
                        $types = if ($type -eq 'certificates') { @('certificates', 'secrets', 'keys') } else { @($type) }
                        $conflict = $false
                        foreach ($kind in $types) {
                            foreach ($entry in @($target[$kind]) + @($target["deleted$kind"])) {
                                if ((Get-KvObjectName $context Destination $entry) -eq $name) { $conflict = $true }
                            }
                        }
                        if ($conflict) { $result.Status = 'Skipped'; $result.Reason = 'DestinationConflict' }
                        elseif (-not $Apply) { $result.Status = 'Planned'; $result.Reason = 'EligibilityRequiresApplyRead' }
                        else { Copy-KvItem $context $type $name $result }
                    }
                }
                catch { $result.Status = 'Failed'; $result.Reason = Get-KvFailureCode $_ }
                Write-KvReport $stream $report
            }
        }
        $after = Get-KvInventory $context Source
        foreach ($type in @('certificates', 'secrets', 'keys')) {
            $old = @{}
            $new = @{}
            foreach ($item in $before[$type]) { $old[(Get-KvObjectName $context Source $item)] = $item | ConvertTo-Json -Depth 15 -Compress }
            foreach ($item in $after[$type]) { $new[(Get-KvObjectName $context Source $item)] = $item | ConvertTo-Json -Depth 15 -Compress }
            foreach ($name in @(@($old.Keys) + @($new.Keys) | Sort-Object -Unique)) {
                if ($old[$name] -cne $new[$name]) { $report.Drift.Add(@{ Type = $type; Name = $name; Reason = 'SourceMetadataChanged' }) }
            }
        }
        $incomplete = @($report.Items | Where-Object { $_.Status -notin @('Migrated', 'Planned') }).Count
        $report.ExitCode = if ($incomplete -or $report.Drift.Count) { 2 } else { 0 }
    }
    catch {
        $report.FatalReason = Get-KvFailureCode $_
        $report.ExitCode = 1
    }
    finally {
        $report.FinishedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        if ($context) { $context.Token = $null; $context.Client.Dispose() }
        if ($handler) { $handler.Dispose() }
        if ($stream) {
            try { Write-KvReport $stream $report }
            catch { $report.ExitCode = 1; $report.FatalReason = 'ReportWriteFailed'; $report.ReportWritten = $false }
            finally { $stream.Dispose() }
        }
    }
    return $report
}

Export-ModuleMember -Function Copy-KeyVaultContent
