# SQL Server database transfer

This package contains a SQL Server database schema and one BCP data file per
table. Load it into a new, empty SQL Server staging database.

SSMS Database Diagrams metadata is intentionally omitted because it is not part
of the application database.

## Requirements

- Windows PowerShell 5.1 or later
- `bcp.exe` and `sqlcmd.exe`
- SSMS or the Microsoft `SqlServer` PowerShell module
- permission to create schema objects and load data; temporary `db_owner` is
  the simplest option for a disposable staging database

## Import

Save the ZIP to a short local path. If it was downloaded, unblock it before
extracting it:

```powershell
Unblock-File .\Database-Transfer.zip
Expand-Archive .\Database-Transfer.zip -DestinationPath C:\Database-Import
```

Create a new, empty target database before running the importer. The source
database name, collation, compatibility level, and server version are recorded
under `source` in `manifest.json`. Use target settings appropriate for your SQL
Server environment.

Open Windows PowerShell and change to the extracted package's `scripts`
directory:

```powershell
Set-Location C:\Database-Import\Extracted-Package\scripts
```

Using Windows authentication:

```powershell
.\Import-BcpPackage.ps1 `
    -TargetServerInstance 'TARGETSQL\INSTANCE' `
    -TargetDatabase 'Database_Transfer_Staging'
```

Using SQL authentication:

```powershell
$credential = Get-Credential

.\Import-BcpPackage.ps1 `
    -TargetServerInstance 'TARGETSQL\INSTANCE' `
    -TargetDatabase 'Database_Transfer_Staging' `
    -Authentication Sql `
    -Credential $credential
```

If the target uses an internally issued or self-signed certificate, add
`-TrustServerCertificate`.

If the script detects BCP older than version 18 and requests the transport
acknowledgement, first confirm the target connection satisfies your network
security requirements, then add `-AcknowledgeBcpTransportSecurity`.

## Result

A successful run ends with `Import complete` and writes an
`import-report.json` file under `logs\import-*`.

Do not edit files inside the package because their hashes are checked before
import. If a failed import changed the staging database, drop and recreate the
database before retrying. Include the import report and table log in any
support request.
