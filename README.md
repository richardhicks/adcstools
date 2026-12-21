# ADCSTools

[![PowerShell Gallery Version](https://img.shields.io/powershellgallery/v/ADCSTools?label=PowerShell%20Gallery)](https://www.powershellgallery.com/packages/ADCSTools)
[![PowerShell Gallery Downloads](https://img.shields.io/powershellgallery/dt/ADCSTools?label=Downloads)](https://www.powershellgallery.com/packages/ADCSTools)
[![License](https://img.shields.io/github/license/richardhicks/adcstools?label=License)](https://github.com/richardhicks/adcstools/blob/main/LICENSE)

PowerShell module for performing administrative tasks on Microsoft Active Directory Certificate Services (AD CS) servers.

## What's New in 3.2

Version 3.2 adds a new function for monitoring Microsoft Online Responders (OCSP) and text file logging for the functions most likely to run unattended:

- **OCSP responder testing** – The new `Test-OcspResponder` function confirms that Online Responders are configured correctly and return valid, correctly signed responses. For each revocation configuration, it reads the configuration status, CA certificate, and signing certificate using the OCSPAdmin interface, then sends a live OCSP request and validates the response: the response status, that it answers the request, that the signature is valid, that the signer is the CA or a delegated responder certificate issued by the CA with the OCSP Signing EKU, and that the response is not stale. RSA (PKCS #1 v1.5 and PSS), ECDSA, and ML-DSA signatures are supported, with ML-DSA verification on PowerShell 7.6 or later. Responders are specified by name or piped in, including from `Get-ADComputer`, and the `-CACertificate` parameter allows the HTTP test to run without the Online Responder management tools. The `-Uri` parameter tests any OCSP responder by URL, including public responders and load-balanced names; without `-CACertificate`, it runs a reachability test only. Responder signing certificates, which are short-lived and renewed automatically, are flagged only when less than 20% of their validity period remains.
- **Run logs for backups and CRL timestamp updates** – `Backup-CertificateServicesDatabase` and `Update-CrlDateTimeStamp` now write a timestamped log file for every run to `C:\ProgramData\RMHCI\PowerShell` (change it with `-LogPath`). Each log records who ran the function and with which parameters, every step taken, any warnings, and the error that stopped a failed run, whether or not `-Verbose` is used. Passwords and other secure values are never written to the log. Runs with `-WhatIf` are logged too. Log files older than 30 days are deleted automatically (change it with `-LogRetentionDays`, or specify `0` to keep all logs). If the log cannot be written, the function displays a warning and carries on.
- **Scheduled backups in one command** – `Backup-CertificateServicesDatabase` adds a `-RegisterScheduledTask` parameter that registers a daily scheduled task running as SYSTEM, using the backup parameters supplied with the command (`-RemotePath`, `-RetentionCount`, and so on). Set the run time with `-At` and the task name with `-TaskName`. A failed backup is recorded as the task's last run result. Backups that include private keys still need a task you create yourself, because a password cannot be stored in the scheduled task.

## What's New in 3.1

Version 3.1 adds a new function for organizations that publish CRLs to multiple file shares or serve them from load-balanced web servers:

- **Consistent CRL timestamps** – The new `Update-CrlDateTimeStamp` function sets the last write time and creation time of published CRL files to the `ThisUpdate` value embedded in the CRL. Because IIS derives the `ETag` and `Last-Modified` HTTP headers from the file's last write time, identical CRLs served by different web servers would otherwise return different ETags and cause unnecessary cache misses. Publication folders are discovered automatically from the CA's `CRLPublicationURLs` configuration, or specified explicitly with `-Path`. The `-RegisterScheduledTask` parameter creates a scheduled task that runs the function each time the CA publishes a CRL (security event ID 4872) and once daily as a safety net, with a summary written to the Application event log on every run.

## What's New in 3.0

Version 3.0 is a major update focused on safety, reliability, and automation. Highlights include:

- **Safer destructive operations** – Functions that modify the CA now perform pre-flight checks before making any changes. Elevation is verified where required, and CA permissions (Manage CA, Issue and Manage Certificates) are validated using the new internal `Test-IsElevated` and `Test-CaPermission` helper functions. High-impact operations require confirmation by default and fully support `-WhatIf`/`-Confirm`.
- **Hardened, automation-friendly backups** – `Backup-CertificateServicesDatabase` now stages and verifies each backup before replacing the previous one, so a failed backup never destroys the last known good copy. Remote archives are timestamped with configurable retention (`-RetentionCount`), backup folder permissions are restricted to SYSTEM and Administrators, and a new `-Password` parameter enables fully non-interactive (scheduled) backups that include private keys. Critical failures throw terminating errors so scheduled tasks and monitoring can detect them.
- **More flexible database cleanup** – `Remove-ExpiredCertificate` now accepts multiple states (including `All`), supports CSV log output (`-Csv`), organizes log files by state with copy-ready certificate thumbprints, performs a database integrity check and free disk space validation before compaction, and returns a summary object for each state processed.
- **Improved database relocation** – `Move-CertificateServicesDatabase` now auto-detects all source locations from the registry (including split database/log configurations), supports placing transaction logs on a separate volume (`-LogDestinationPath`), validates free space and destination paths up front, secures destination folder permissions, and automatically rolls back on failure.
- **Revocation reason support** – `Revoke-ValidIssuedCertificate` adds a `-Reason` parameter (default `CessationOfOperation`) and validates CA permissions before revoking, with guidance for role-separated CAs.
- **Remote administration** – The Active Directory query functions (`Get-ADCertificateTemplate`, `Get-Oid`, `Get-PublishedCertificateTemplate`) now support `-Server` and `-Credential` parameters, plus wildcard filtering by name, display name, or OID.
- **More reliable SID resolution** – `Get-Sid` now reads the current user's SID directly from the process token, eliminating ambiguous name lookups (for example, when a local and domain account share the same name). Failed lookups now raise standard PowerShell errors that scripts can catch with `-ErrorAction Stop` or `try`/`catch`, with clearer guidance when a machine SID lookup fails on a non-domain-joined computer.
- **Structured output** – Functions now emit `PSCustomObject` results to the pipeline, so output can be filtered, sorted, and exported like any other PowerShell object.

## Description

ADCSTools is a collection of PowerShell functions designed to simplify the management and administration of Microsoft Active Directory Certificate Services (AD CS). It provides tools for backing up and relocating the CA database, managing certificate templates, removing expired certificates, revoking certificates, and more.

## Installation

### PowerShell Gallery

```powershell
Install-Module -Name ADCSTools -Scope CurrentUser
```

### Manual Installation

1. Download the module files from the [GitHub repository](https://github.com/richardhicks/adcstools).
2. Copy the `ADCSTools` folder to a PowerShell module directory (e.g., `$env:USERPROFILE\Documents\PowerShell\Modules\`).
3. Import the module:

```powershell
Import-Module -Name ADCSTools
```

## Functions

| Function | Description |
|---|---|
| [Backup-CertificateServicesDatabase](#backup-certificateservicesdatabase) | Back up the CA server database and configuration information |
| [Get-ADCertificateTemplate](#get-adcertificatetemplate) | Retrieve certificate templates from Active Directory |
| [Get-Oid](#get-oid) | Retrieve information about custom OID objects in Active Directory |
| [Get-PublishedCertificateTemplate](#get-publishedcertificatetemplate) | Retrieve published certificate templates in AD CS |
| [Get-Sid](#get-sid) | Get the Security Identifier (SID) of the current user or computer |
| [Move-CertificateServicesDatabase](#move-certificateservicesdatabase) | Move the CA server database and log files to another folder or volume |
| [Remove-ExpiredCertificate](#remove-expiredcertificate) | Delete expired certificates from the CA server database |
| [Revoke-ValidIssuedCertificate](#revoke-validissuedcertificate) | Revoke all valid issued certificates on a CA server |
| [Test-OcspResponder](#test-ocspresponder) | Test Online Responders (OCSP) for valid, correctly signed responses |
| [Update-CrlDateTimeStamp](#update-crldatetimestamp) | Set the timestamp of published CRL files to the CRL ThisUpdate value |

The module also includes private helper functions used internally: `Test-IsElevated` and `Test-CaPermission` validate elevation and CA permissions, and `Start-AdcsToolsLog` and `Write-AdcsToolsLog` write the run logs. These are not exported.

## Usage

### Backup-CertificateServicesDatabase

Back up the CA server database and additional configuration information, including registry entries, CAPolicy.inf, CSP settings, published templates, database locations, machine SID, and CA certificate thumbprint. Backups are staged and verified before the previous backup is replaced, and remote archives are timestamped with automatic retention pruning. Suitable for scheduled (non-interactive) use, and `-RegisterScheduledTask` registers a daily backup task for you. Returns a summary object describing the completed backup. Supports `-WhatIf`.

Each run writes a log file named `Backup-CertificateServicesDatabase-<yyyyMMdd-HHmmss>.log` to the log folder. The timestamp matches the archive name, so each log can be matched to its archive. The log records each backup step, the database file verified, the CA certificate thumbprint, the archives created and deleted, and the error if the backup fails. The private key password is never logged, and the log is written outside the backup folder, so it is not included in the archive.

> **Note:** Requires elevated (administrator) privileges.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-LocalPath` | String | No | Local file path to store backup files. Permissions are restricted to SYSTEM and Administrators. Default: `C:\CaBackup` |
| `-RemotePath` | String | No | Remote file path to store the timestamped backup archive (.zip) |
| `-IncludePrivateKey` | Switch | No | Include private keys in the backup |
| `-Password` | SecureString | No | Password to protect exported private keys. Required for non-interactive (scheduled) use with `-IncludePrivateKey` |
| `-RetentionCount` | Int | No | Number of archive files to retain in the remote path. Default: 14 |
| `-LogPath` | String | No | Folder for the log file. Created if it does not exist. Default: `C:\ProgramData\RMHCI\PowerShell` |
| `-LogRetentionDays` | Int | No | Days to keep log files from earlier runs. `0` keeps all log files. Default: `30` |
| `-RegisterScheduledTask` | Switch | No | Register a scheduled task running as SYSTEM that runs the backup daily with the backup parameters supplied, instead of backing up now. Cannot be used with `-IncludePrivateKey` or `-Password` |
| `-At` | DateTime | No | Time of day the scheduled backup runs. Used with `-RegisterScheduledTask`. Default: `2:35 AM` |
| `-TaskName` | String | No | Name of the scheduled task. An existing task with the same name is replaced. Used with `-RegisterScheduledTask`. Default: `Backup-CertificateServicesDatabase` |

> **Note:** The scheduled task runs as SYSTEM, so it reaches `-RemotePath` using the CA server's computer account (for example, `CA1$`). Grant that account Modify permission on both the share and the folder. Run `-RegisterScheduledTask` again after the module is updated or moved.

#### Examples

```powershell
# Back up the CA database to the default location
Backup-CertificateServicesDatabase

# Back up the CA database and include private keys (prompts for a password)
Backup-CertificateServicesDatabase -IncludePrivateKey

# Scheduled backup including private keys using a previously stored password
Backup-CertificateServicesDatabase -IncludePrivateKey -Password (Import-CliXml -Path C:\Secure\backup-password.xml).Password

# Back up the CA database locally and copy a compressed archive to a remote file server
Backup-CertificateServicesDatabase -LocalPath 'C:\Temp\CaBackup' -RemotePath '\\fs1.corp.example.net\pki\backup\'

# Write the log file to a different folder and keep logs for 90 days
Backup-CertificateServicesDatabase -RemotePath '\\fs1.corp.example.net\pki\backup\' -LogPath 'D:\Logs\PKI' -LogRetentionDays 90

# Register a scheduled task that backs up to a remote file server every day at 2:35 AM
Backup-CertificateServicesDatabase -RemotePath '\\fs1.corp.example.net\pki\backup\' -RegisterScheduledTask
```

---

### Get-ADCertificateTemplate

Retrieve certificate templates from Active Directory and return their names, display names, and OIDs. This is helpful for troubleshooting certificate enrollment issues. Supports filtering with wildcards and querying remote domains.

> **Note:** Requires the `ActiveDirectory` PowerShell module.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-Name` | String | No | Template name to retrieve. Accepts wildcards and matches the template name, display name, or OID. Default: all templates |
| `-Server` | String | No | A specific domain controller or domain to query |
| `-Credential` | PSCredential | No | Alternate credentials for the Active Directory query |

#### Examples

```powershell
# Retrieve all certificate templates from Active Directory
Get-ADCertificateTemplate

# Retrieve templates matching a wildcard pattern
Get-ADCertificateTemplate -Name 'LabNdes*'

# Retrieve templates from a specific domain controller using alternate credentials
Get-ADCertificateTemplate -Server 'dc1.corp.example.net' -Credential (Get-Credential)
```

---

### Get-Oid

Retrieve information about custom OID objects in Active Directory. The function automatically detects the domain's Configuration partition and searches the Public Key Services container. Search by OID value or display name (with wildcard support), or omit the identity to return all custom OID objects.

> **Note:** Requires the `ActiveDirectory` PowerShell module.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-Identity` | String | No | An OID value (dotted-decimal) or a display name (wildcards supported). Aliases: `Oid`, `DisplayName`. Default: all custom OID objects |
| `-Server` | String | No | A specific domain controller or domain to query |
| `-Credential` | PSCredential | No | Alternate credentials for the Active Directory query |

#### Examples

```powershell
# Retrieve all custom OID objects
Get-Oid

# Retrieve information about a specific OID
Get-Oid -Oid '1.3.6.1.4.1.311.21.8.2358923.5642938.1735024.6412058.9371604.213.5194392.8460315'

# Retrieve OID objects by display name using a wildcard
Get-Oid 'Enterprise*'
```

---

### Get-PublishedCertificateTemplate

Retrieve a list of certificate templates published in Active Directory Certificate Services. The output includes one object per published template with a Boolean property for each enrollment server indicating whether that server has published the template.

> **Note:** Requires the `ActiveDirectory` PowerShell module.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-Server` | String | No | A specific domain controller or domain to query |
| `-Credential` | PSCredential | No | Alternate credentials for the Active Directory query |

#### Examples

```powershell
# Retrieve all published certificate templates
Get-PublishedCertificateTemplate

# Retrieve published templates from a specific domain controller using alternate credentials
Get-PublishedCertificateTemplate -Server dc1.corp.example.net -Credential (Get-Credential)
```

---

### Get-Sid

Get the Security Identifier (SID) of the current user or the local computer. The user SID is read directly from the current process token. The machine SID is the SID of the computer's domain account and requires the computer to be domain-joined. Returns an object with `Principal` and `SID` properties.

> **Note:** Retrieving the machine SID requires the computer to be domain-joined and a domain controller to be reachable.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-SidType` | String | No | Type of SID to retrieve: `User` or `Machine`. Default: `User` |

#### Examples

```powershell
# Get the SID for the current user
Get-Sid -SidType User

# Get the SID for the current computer's domain account
Get-Sid -SidType Machine
```

---

### Move-CertificateServicesDatabase

Move the CA server database, transaction log, and checkpoint files to another folder or volume. Source locations are automatically detected from the certificate services registry configuration, including configurations where the database and log files are split across different volumes. Transaction logs can optionally be placed in a separate destination. The function validates free disk space and destination paths before making changes, secures destination folder permissions, and automatically rolls back if the move fails. The original files are preserved in the source location(s) so the move can be reversed if required. Supports `-WhatIf`; confirmation is required by default.

> **Note:** Requires elevated (administrator) privileges.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-DestinationPath` | String | Yes | New location for the CA database. Alias: `DbPath` |
| `-LogDestinationPath` | String | No | Separate location for transaction log and checkpoint files. If omitted, all files are consolidated in `DestinationPath`. Alias: `LogPath` |

#### Examples

```powershell
# Move the CA database, log, and checkpoint files to a new volume (sources auto-detected)
Move-CertificateServicesDatabase -DestinationPath 'D:\CaDatabase\'

# Move the database and log files to separate volumes
Move-CertificateServicesDatabase -DbPath 'D:\CaDatabase\' -LogPath 'E:\CaLogs\'
```

---

### Remove-ExpiredCertificate

Delete expired certificates from the CA server database. Supports processing multiple certificate states in a single run (including `All`), filtering by certificate template OID and date, and optional CSV log output. Log files are written to a per-state subfolder with timestamped file names, and certificate thumbprints are recorded without embedded spaces so they can be copied directly from the log. If the database query for a state fails, that state is skipped with a warning and the remaining states are still processed. Optionally compact the database after cleanup — an integrity check and free disk space validation are performed first, and the Certificate Services service is always restarted. Returns a summary object for each state processed. Supports `-WhatIf`; deleting records requires confirmation by default.

> **Note:** The Certificate Services service must be installed and running.

> **Note:** Deleting records requires the Manage CA permission on the certification authority. Compacting the database requires an elevated PowerShell session. This function parses `certutil.exe` output and requires an English operating system display language.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-State` | String[] | Yes | Certificate record type(s) to delete: `Denied`, `Failed`, `Issued`, `Revoked`, or `All`. Multiple values may be specified |
| `-Template` | String | No | OID of a specific certificate template to filter by |
| `-Date` | DateTime | No | Records older than this date will be deleted. Must be no later than today. Default: today |
| `-Delete` | Switch | No | Perform the actual deletion. Without this, the command runs in view-only mode |
| `-LogFilePath` | String | No | Location to store log files. Default: user's temp directory |
| `-Csv` | Switch | No | Create an additional log file in CSV format alongside the standard text log. Requires a second database query, which may increase processing time on CA servers with large databases |
| `-CompactDatabase` | Switch | No | Compact the CA database after maintenance (recommended). Only valid with `-Delete`; ignored in view-only mode. Aliases: `Compress`, `CompressDatabase` |

#### Examples

```powershell
# View all expired Denied certificates (view-only mode)
Remove-ExpiredCertificate -State Denied

# Delete all expired Failed certificates (confirmation required)
Remove-ExpiredCertificate -State Failed -Delete

# View expired Issued and Denied certificates and create CSV log files
Remove-ExpiredCertificate -State Issued, Denied -Csv

# Delete expired Revoked certificates older than a specific date
Remove-ExpiredCertificate -State Revoked -Date 12/31/2022 -Delete

# View expired Issued certificates for a specific certificate template
Remove-ExpiredCertificate -State Issued -Template '1.3.6.1.4.1.311.21.8.8823763.7881424.11597667.39223303.50834909.808.1387547.7582140'

# Delete all expired certificates of every state without prompting and compact the database
Remove-ExpiredCertificate -State All -Delete -Confirm:$false -CompactDatabase
```

---

### Revoke-ValidIssuedCertificate

Revoke all valid issued certificates on a CA server. This is commonly used when retiring a Certificate Authority. A revocation reason can be specified (default: `CessationOfOperation`). CA permissions are validated before any changes are made. Supports `-WhatIf` and `-Force` to skip confirmation.

> **Warning:** This action is irreversible. Use with caution.

> **Note:** Revoking certificates requires the Issue and Manage Certificates permission. Publishing a CRL with `-IssueCrl` also requires the Manage CA permission. On a CA with role separation enforced, run without `-IssueCrl` and publish the CRL separately as a CA administrator.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-IssueCrl` | Switch | No | Issue a new Certificate Revocation List (CRL) after revocation. Alias: `Crl` |
| `-Reason` | String | No | Revocation reason: `Unspecified`, `KeyCompromise`, `CACompromise`, `AffiliationChanged`, `Superseded`, or `CessationOfOperation`. Default: `CessationOfOperation` |
| `-Force` | Switch | No | Skip the confirmation prompt |

#### Examples

```powershell
# Revoke all valid issued certificates (with confirmation prompt)
Revoke-ValidIssuedCertificate

# Revoke all valid issued certificates and issue a new CRL
Revoke-ValidIssuedCertificate -IssueCrl

# Revoke all valid issued certificates with a specific reason
Revoke-ValidIssuedCertificate -Reason CACompromise -IssueCrl

# Simulate the revocation without performing it
Revoke-ValidIssuedCertificate -WhatIf
```

### Test-OcspResponder

Test one or more Microsoft Online Responders (OCSP) to ensure they return valid, correctly signed responses. Responders are specified by name or piped in, including computer objects from `Get-ADComputer`, or by URL with `-Uri`. Two checks run against each responder:

- **Configuration check** – Reads each revocation configuration using the OCSPAdmin COM interface and reports the configuration status, the CA certificate, and the configured signing certificate. Configuration errors and expired or expiring certificates are flagged.
- **HTTP test** – Sends an OCSP request for the responder's own signing certificate (or a random or specified serial number) and validates the response: the response status, that it answers the request, that the signature is valid, that the signer is authorized (the CA itself, or a certificate issued by the CA with the OCSP Signing EKU), and that the response is not stale.

Any OCSP responder, including public responders that are not Microsoft Online Responders, can be tested with `-Uri`. The configuration check is skipped. Specify `-CACertificate` to run the full HTTP test. Without it, a valid request cannot be built, so the function sends a request for an unknown CA, confirms the responder returns a well-formed OCSP response, and reports a warning. A URL passed to `-ComputerName` is treated the same way, and an HTTPS URL produces a warning because OCSP is normally served over HTTP.

RSA (PKCS #1 v1.5 and PSS), ECDSA, and ML-DSA signatures are supported. One result object is returned per responder per CA, with a `Result` of `Pass`, `Warning`, or `Fail` and a `Reason` explaining any problems. The `SignerCertificate` property contains the certificate that signed the response.

> **Note:** The configuration check requires the Online Responder management tools (`RSAT-Online-Responder` on Windows Server, or the `Rsat.CertificateServices.Tools` capability on Windows clients) and administrative rights on the responder. Use `-CACertificate` to run the HTTP test without them. Verifying ML-DSA signatures requires PowerShell 7.6 or later on a version of Windows that supports ML-DSA; on other hosts the signature check is reported as a warning.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-ComputerName` | String[] | Yes* | The DNS host name of one or more Online Responders. Accepts pipeline input. Aliases: `DnsHostName`, `Name` |
| `-Uri` | String[] | Yes* | The full URL of one or more OCSP responders. Skips the configuration check. Cannot be used with `-Path`, `-SkipConfigurationCheck`, or `-SkipHttpTest` |
| `-CACertificate` | Object[] | No | CA certificates (X509Certificate2 objects or file paths) to test against each responder instead of the responder's configured CAs. Required with `-Uri` for a full test |
| `-SerialNumber` | String | No | Hexadecimal serial number of a certificate to query. The answer is reported for information only. Some responders, such as Cloudflare's, return `internalError` for random serial numbers; this is reported as a warning, and `-SerialNumber` is needed for a full test |
| `-Path` | String | No | The web path of the OCSP endpoint when `-ComputerName` is used. Default: `/ocsp` |
| `-TimeoutSeconds` | Int | No | HTTP timeout in seconds. Default: `15` |
| `-ExpirationWarningDays` | Int | No | Days before expiration at which CA certificates are reported as a warning. Default: `30`. Responder signing certificates are reported only when less than 20% of their validity period remains |
| `-SkipConfigurationCheck` | Switch | No | Run only the HTTP test. Requires `-CACertificate` |
| `-SkipHttpTest` | Switch | No | Run only the configuration check |

\* Specify either `-ComputerName` or `-Uri`.

#### Examples

```powershell
# Test every revocation configuration on two Online Responders
Test-OcspResponder -ComputerName ocsp1.corp.example.net, ocsp2.corp.example.net

# Test Online Responders found in Active Directory
Get-ADComputer -Filter 'Name -like "OCSP*"' | Test-OcspResponder

# Run only the HTTP test against a load-balanced name, without the management tools
Test-OcspResponder -ComputerName ocsp.corp.example.net -CACertificate C:\Certs\IssuingCA.cer -SkipConfigurationCheck

# Test a public OCSP responder by URL for a specific certificate
Test-OcspResponder -Uri http://ocsp.example.com/ -CACertificate C:\Certs\PublicIssuingCA.cer -SerialNumber 0A1B2C3D4E5F

# Confirm an OCSP responder is reachable (no CA certificate, so the signature and status are not tested)
Test-OcspResponder -Uri http://ocsp.example.com/

# Show every property of any result that is not Pass
Test-OcspResponder -ComputerName ocsp1.corp.example.net | Where-Object Result -ne 'Pass' | Format-List *
```

### Update-CrlDateTimeStamp

Set the file system timestamp of published certificate revocation list (CRL) files to the `ThisUpdate` value embedded in the CRL. When a CA publishes CRL files to multiple file shares, or when several load-balanced web servers serve the same CRL, the last write time of each copy differs slightly. IIS derives the `ETag` and `Last-Modified` HTTP headers from the file's last write time, so identical CRLs return different ETags. Setting every copy to the signed `ThisUpdate` value makes the timestamps identical regardless of which server wrote the file. The operation is idempotent and safe to run repeatedly. Supports `-WhatIf`.

When `-Path` is omitted, publication folders are discovered from the `CRLPublicationURLs` registry value of the active CA. Only file system entries flagged for base or delta CRL publication are used. Each run writes a summary event to the Application event log using the source `Update-CrlDateTimeStamp`: event ID 1000 (Information) on success, 1001 (Warning) when a location was inaccessible or a file could not be updated, and 1002 (Error) when the run fails.

Each run also writes a more detailed log file named `Update-CrlDateTimeStamp-<yyyyMMdd-HHmmss>.log` to the log folder. The log records the locations and files processed, the old and new timestamp of each file updated, retries, warnings, and the run summary. Registering the scheduled task is not logged.

> **Note:** The scheduled task is triggered by security event ID 4872, which is only logged when success auditing is enabled for the Certification Services subcategory (`auditpol /set /subcategory:"Certification Services" /success:enable`) and the CA audit filter includes CRL publishing (`certutil -setreg CA\AuditFilter 127` followed by a restart of the CertSvc service). The task imports the module from its installation path at registration time, so run `-RegisterScheduledTask` again after the module is updated or moved. Install the module in the `AllUsers` scope so the task, which runs as SYSTEM, can load it.

#### Parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-Path` | String[] | No | One or more folders or CRL files to process. When omitted, publication locations are discovered from the local CA configuration |
| `-DelaySeconds` | Int | No | Seconds to wait before processing files, allowing the CA to finish writing when triggered by an event. Default: `0` |
| `-RetryCount` | Int | No | Number of times to retry a file that is locked or in use. Default: `3` |
| `-RetryDelaySeconds` | Int | No | Seconds to wait between retries. Default: `5` |
| `-LogPath` | String | No | Folder for the log file. Created if it does not exist. Default: `C:\ProgramData\RMHCI\PowerShell` |
| `-LogRetentionDays` | Int | No | Days to keep log files from earlier runs. `0` keeps all log files. Default: `30` |
| `-RegisterScheduledTask` | Switch | No | Register a scheduled task running as SYSTEM that runs the function on security event ID 4872 and once daily. Also registers the event log source |
| `-TaskName` | String | No | Name of the scheduled task to register. Default: `Update-CrlDateTimeStamp` |

#### Examples

```powershell
# Discover CRL publication folders from the CA configuration and update timestamps
Update-CrlDateTimeStamp

# Process CRL files in specific folders without reading the CA configuration
Update-CrlDateTimeStamp -Path '\\fs1.corp.example.net\pki\', '\\fs2.corp.example.net\pki\'

# Report which files would be updated without making changes
Update-CrlDateTimeStamp -WhatIf

# Write the log file to a different folder and keep logs for 90 days
Update-CrlDateTimeStamp -LogPath 'D:\Logs\PKI' -LogRetentionDays 90

# Register a scheduled task that runs whenever the CA publishes a CRL
Update-CrlDateTimeStamp -RegisterScheduledTask
```

## Requirements

- Windows Server with the Active Directory Certificate Services (AD CS) role installed (for CA-specific functions).
- The `ActiveDirectory` PowerShell module (for functions that query Active Directory).
- Administrative privileges (for functions that modify CA configuration or services).
- Appropriate CA permissions (Manage CA, Issue and Manage Certificates) for functions that modify the CA database or revoke certificates.

## Author

**Richard M. Hicks** - [Richard M. Hicks Consulting, Inc.](https://www.richardhicks.com/)

- Website: [https://www.richardhicks.com/](https://www.richardhicks.com/)
- GitHub: [https://github.com/richardhicks/adcstools](https://github.com/richardhicks/adcstools)
- X: [@richardhicks](https://x.com/richardhicks)

## License

This project is licensed under the [MIT License](https://github.com/richardhicks/adcstools/blob/main/LICENSE).

## Copyright

&copy; 2024-2026 Richard M. Hicks Consulting, Inc. All rights reserved.
