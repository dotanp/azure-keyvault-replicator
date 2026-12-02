# Azure Key Vault Replicator

Latest-version-only, best-effort migration between **existing Azure Key Vaults in the same Entra tenant**, including different subscriptions and geographies.

**The source is read-only. The tool never deletes, purges, recovers, enables, renews, or regenerates anything. It does not grant, revoke, or copy permissions.** Existing destination objects are skipped.

## What can be copied?

| Content | Behavior |
| --- | --- |
| Readable latest standalone secret | Copy value, tags, content type, enabled state, not-before, and expiration |
| Latest exportable software-key certificate | Import the certificate/private-key bundle, supported metadata, and chain ordering |
| Certificate-managed key and secret | Handled only through their certificate; never copied independently |
| Standalone private, symmetric, or HSM key | Unsupported: Key Vault does not expose its private key material |
| Non-exportable/HSM-backed certificate | Skip; never substitute a public-only certificate |
| Disabled/unreadable latest version | Skip; never fall back to an older version or change the source |
| Active or soft-deleted destination name | Skip; never overwrite, recover, or purge |

Secret expiration/not-before dates are retained, including already-expired dates when the secret remains readable. Certificate validity is embedded in the X.509 certificate; Azure may reject an expired certificate import. Unsupported formats or certificate bundles are explicitly reported.

This is **not a full-fidelity clone, vault-wide snapshot, synchronization service, or reusable backup**. Destination objects receive new IDs, versions, and creation/update timestamps. Older versions, deleted objects, standalone keys, vault/network configuration, access policies, role assignments, certificate contacts/issuers, and rotation/renewal integrations are not migrated. Applications are not redirected to the destination.

### Why not native backup/restore?

[Microsoft's native backup/restore](https://learn.microsoft.com/en-us/azure/key-vault/general/backup?tabs=azure-cli) restores only within the **same subscription and Azure geography**, even when both subscriptions belong to one tenant. It also backs up all object versions, not just the latest. Changing subscription context cannot bypass this restriction.

Use native backup/restore instead when its constraints fit and preservation of historical versions is required. This tool deliberately uses latest-value retrieval and recreation for cross-boundary migration. There is no unsafe fallback for non-exportable keys.

## Prerequisites

- A currently supported, patched PowerShell 7 release (minimum engine version 7.4).
- Azure CLI 2.54 or later on `PATH`.
- Existing source and destination vaults in the **same tenant and active Azure cloud**. Azure public, US Government, and China cloud endpoints are recognized; custom clouds are rejected.
- ARM metadata read permission and the data-plane permissions below.
- A network path to both vaults. Private-only vaults require an approved private-network runner and working private DNS. An Azure VM's managed identity does not bypass a vault firewall.
- An existing, trusted directory for the report. Use a fresh report filename on each invocation; existing files are never replaced.

### Authenticate

From a workstation or other authorized runner:

```powershell
az login --tenant '<tenant-id>'
```

From an Azure VM with a system-assigned managed identity:

```powershell
az login --identity
```

For a user-assigned managed identity:

```powershell
az login --identity --client-id '<managed-identity-client-id>'
```

The identity must already have access to both subscriptions/vaults. The tool uses explicit subscription IDs and does not change the global CLI subscription or perform additional login/role grants.

## Preview, then apply

```powershell
$source = '/subscriptions/<source-subscription-id>/resourceGroups/<source-rg>/providers/Microsoft.KeyVault/vaults/<source-vault>'
$destination = '/subscriptions/<destination-subscription-id>/resourceGroups/<destination-rg>/providers/Microsoft.KeyVault/vaults/<destination-vault>'

# Metadata only: no secret/private-key retrieval and no destination writes.
./Copy-KeyVaultContent.ps1 `
    -SourceVaultId $source `
    -DestinationVaultId $destination `
    -ReportPath ./preview-report.json

# Use a dedicated destination or pause ALL other destination writers first.
./Copy-KeyVaultContent.ps1 `
    -SourceVaultId $source `
    -DestinationVaultId $destination `
    -ReportPath ./migration-report.json `
    -Apply `
    -ConfirmDestinationExclusiveAccess

$LASTEXITCODE
```

`-Apply` requires the exclusive-access acknowledgment. It is an operator assertion, not an Azure lock. **Secret-set and certificate-import can create additional versions; Key Vault does not offer a documented conditional-create guarantee for these operations.** Conflict checks are repeated immediately before writing, but cannot eliminate concurrent-writer races. Do not run multiple migrations into the same destination simultaneously.

Preview identifies metadata-level candidates; private-key exportability and actual value/import permissions are verified during apply. A preview is not proof that all objects are copyable. Only the latest service-returned version is read; the report records its exact source version. No historical value is fetched as a fallback.

## Permissions

Provision permissions separately, using your organization's approval process. **The tool never creates roles or assignments, copies permissions, or changes the vault authorization model.** New objects inherit access already configured on the destination; this does not mean only the operator can access them.

| Scope | Minimum capabilities |
| --- | --- |
| Both vault ARM resources | `Microsoft.KeyVault/vaults/read` |
| Source data plane | List secrets (including managed metadata), keys, and certificates; read the latest secrets and certificates, including the certificate's referenced secret |
| Destination data plane | List/read active and deleted secret/key/certificate metadata for conflicts; set secrets; import certificates; read resulting secrets/certificates and list versions for verification |

For RBAC, relevant data actions are:

- Source: `Microsoft.KeyVault/vaults/secrets/readMetadata/action`, `Microsoft.KeyVault/vaults/secrets/getSecret/action`, `Microsoft.KeyVault/vaults/certificates/read`, `Microsoft.KeyVault/vaults/keys/read`.
- Destination: the corresponding read actions plus `Microsoft.KeyVault/vaults/secrets/write` and `Microsoft.KeyVault/vaults/certificates/import/action`.
- For legacy access policies: source secrets `get,list`, certificates `get,list`, keys `list`; destination secrets `get,list,set`, certificates `get,list,import`, keys `get,list`.

Have the exact deleted-object listing/read capabilities reviewed for your authorization model. Do not silently skip an inaccessible conflict inventory: it is a fatal preflight error. Write access cannot be conclusively proven without performing a write; failures remain explicit per-object results.

Use custom least-privilege roles scoped to the individual vaults where appropriate. Built-in Officer roles also permit destructive operations and are broader than required. Source write, backup, delete/purge, resource move, and access-management permissions are not required.

See [Microsoft's data-action reference](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/security) and [RBAC guide](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide).

## Reporting, verification, and retries

The JSON report contains object names/types, source/destination versions, statuses, sanitized reason codes, drift, and timestamps; never values, tags, payloads, tokens, private keys, or secret-derived hashes. Treat names/version IDs as operational metadata and protect the report.

- `Migrated`: value/certificate identity, supported metadata, and a single destination version were verified. Certificate validation inspects private-key-bearing PFX/PEM bags in memory without importing keys into an OS key store; Azure validates the imported key/certificate pairing.
- `Planned`: metadata-level preview candidate only.
- `Skipped` / `Unsupported` / `Failed`: explicit reason; other independent items continue.
- `Uncertain`: a write response was lost/rejected and the destination was checked, but success cannot safely be asserted. The write is **not repeated** and no rollback/deletion is attempted.

| Exit code | Meaning |
| --- | --- |
| `0` | All candidates verified, or a preview completed without known exclusions |
| `2` | Partial result: skips, unsupported objects, uncertainty, verification failure, or detected drift |
| `1` | Fatal authentication, configuration, inventory, or report failure |

Safe reads use bounded retries for throttling/transient HTTP responses, with `Retry-After` up to 60 seconds and at most four attempts. Writes retry explicit throttling/authentication rejection, but not ambiguous transport failures or 5xx responses. Source metadata is re-inventoried for drift, but rapid changes between observations can escape detection. There is no vault-wide snapshot or transactional rollback.

Permission-copy and migration-limit warnings always appear, including on partial or failed runs. Recognized network/RBAC rejections use safe reason codes such as `KeyVaultForbiddenByConnection`; raw service error messages are not emitted. Reports are checkpointed after each object; interruption may leave an incomplete report with its initial failure exit code.

## Sensitive-data handling

- Payloads travel over normally validated HTTPS and are processed in memory. HTTP redirects, arbitrary endpoints, insecure TLS bypasses, source writes, permission-management requests, and destructive operations are blocked.
- Tokens and values are never supplied as subprocess arguments. Azure CLI handles authentication/token caching; its cache exists outside this tool and must be protected.
- The tool intentionally writes only the sanitized report, with owner-only permissions (Unix `0600`; a protected current-user ACL on Windows). Existing report files are not overwritten.
- Managed strings/cryptographic libraries cannot guarantee zeroization. Use an encrypted, hardened host; protect swap, crash dumps, backups, privileged process inspection, and shell transcripts. Never add payload logging.
- No local plaintext backup/export files are created. No content is sent to services other than the authenticated Azure endpoints.
- Reports/export/key/token patterns are ignored by Git. Never commit actual reports, credentials, or environment-specific vault identifiers.

## Development

Install the pinned **development-only** modules into an isolated folder:

```powershell
$requirements = Import-PowerShellDataFile ./tools/RequiredModules.psd1
foreach ($name in $requirements.Keys) {
    Save-Module -Name $name -RequiredVersion $requirements[$name] -Repository PSGallery -Path ./.tools -Force
}
$env:PSModulePath = "$(Join-Path $PWD '.tools')$([IO.Path]::PathSeparator)$env:PSModulePath"
./tools/Test.ps1
```

Pester mocks the Azure boundary; ordinary tests/CI need no Azure credentials and cannot contact a vault. CI runs static analysis and tests on Windows and Linux. Live testing is separate and requires explicitly authorized, dedicated vaults with synthetic fixtures and a permitted network path; the tool never provisions or cleans up Azure resources.

### Further Microsoft references

- [Key export/migration restrictions](https://learn.microsoft.com/en-us/azure/key-vault/general/migrate-key-workloads)
- [Certificate composition and exportability](https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates)
- [Latest secret retrieval](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret?view=rest-keyvault-secrets-2025-07-01)
- [Secret creation/versioning](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/set-secret/set-secret?view=rest-keyvault-secrets-2025-07-01)
- [Certificate import](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/import-certificate/import-certificate?view=rest-keyvault-certificates-2025-07-01)
