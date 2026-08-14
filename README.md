# SQL Server BCP transfer toolkit

A PowerShell toolkit for moving a SQL Server database when you can read the
database but cannot take or restore a native `.bak` backup.

The exporter produces a self-contained logical transfer package:

- schema scripted with SQL Server Management Objects (SMO);
- one Unicode-native BCP data file and XML format file per table;
- SHA-256 hashes, byte lengths, row counts, and database metadata in a manifest;
- an importer that validates the package, builds the schema, loads the data,
  restores supported database state, and verifies the result.

This is intended for SQL Server-to-SQL Server staging and modernization work.
It is not a replacement for a native backup when an exact operational clone is
required.

## Requirements

- Windows PowerShell 5.1 or later
- Microsoft `bcp.exe`
- either the Microsoft `SqlServer` PowerShell module or an installed copy of
  SQL Server Management Studio containing SMO
- source database `VIEW DEFINITION` and `SELECT` permission on every table

The scripts do not install dependencies. When the `SqlServer` module is not
available, they locate and load SMO from the existing SSMS installation.

If Windows marks cloned or downloaded scripts as remote, inspect them and use
your organization's approved signing process or `Unblock-File` before running
them. A one-process test can also be launched without changing machine policy:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Repository.ps1
```

## Export

Clone or download this repository, then open Windows PowerShell in its root.

Run the read-only preflight first:

```powershell
.\scripts\Export-BcpPackage.ps1 `
    -ServerInstance 'SQLSERVER\INSTANCE' `
    -Database 'LegacyApp' `
    -PreflightOnly
```

Export after the preflight passes:

```powershell
.\scripts\Export-BcpPackage.ps1 `
    -ServerInstance 'SQLSERVER\INSTANCE' `
    -Database 'LegacyApp' `
    -OutputDirectory 'D:\Database-Transfers\LegacyApp-20260814'
```

For SQL authentication, supply a credential object:

```powershell
$credential = Get-Credential

.\scripts\Export-BcpPackage.ps1 `
    -ServerInstance 'SQLSERVER\INSTANCE' `
    -Database 'LegacyApp' `
    -Authentication Sql `
    -Credential $credential `
    -PreflightOnly
```

Passwords are not written to the manifest or logs. BCP necessarily receives a
SQL-authentication password in its process arguments while each BCP process is
running.

If BCP is older than version 18, the script requires
`-AcknowledgeBcpTransportSecurity`. Use it only after confirming that the
server or DSN provides transport encryption. `-TrustServerCertificate` handles
certificate-chain validation; it is not a substitute for encryption.

Useful exporter options include:

- `-TablesOnly` to omit programmable objects;
- `-TargetSqlServerVersion` to have SMO target a known receiver version;
- `-TrustServerCertificate` for an internally issued or self-signed server
  certificate;
- `-AdditionalBcpArguments` for approved, version-specific BCP settings.

The exporter never overwrites a nonempty output directory. A successful
package contains `manifest.json` and no `EXPORT-INCOMPLETE.txt` marker.

## Import

Every generated package contains its own `README.md` and a hash-tracked copy of
`Import-BcpPackage.ps1`. The receiving team follows those packaged instructions
and loads into a new, empty target database.

In short:

```powershell
Set-Location C:\Path\To\ExtractedPackage\scripts

.\Import-BcpPackage.ps1 `
    -TargetServerInstance 'TARGETSQL\INSTANCE' `
    -TargetDatabase 'LegacyApp_Staging'
```

A successful import writes an `import-report.json` under `logs\import-*` and
finishes without an `IMPORT-INCOMPLETE.txt` marker.

## Safety and fidelity

BCP Unicode-native files are not encrypted. Transparent Data Encryption protects
database files at rest but does not remain attached to values exported through
normal queries. Protect packages according to the sensitivity of their data.

The exporter stops rather than silently mishandling unsupported or ambiguous
features, including Always Encrypted, row-level security, recoverability-sensitive
keys, several specialized table types, Service Broker application objects, and
unmapped external dependencies. Its error message identifies any explicit
review acknowledgement available for a condition.

BCP operates one table at a time. For the cleanest result, stop application
writes, use a maintenance window, or export from a transactionally consistent
copy. Row-count checks cannot prove cross-table consistency while writes occur.

The logical package deliberately omits environment-specific security and
infrastructure objects such as logins, users, grants, physical files, Agent
jobs, linked servers, and encryption certificates. Computed columns are
recalculated and `rowversion` values are regenerated at the target.

SSMS Database Diagrams support objects, including `dbo.sysdiagrams`, are design
metadata and are intentionally omitted.

## Repository validation

The repository includes a dependency-free check for script syntax and required
companion files:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Repository.ps1
```

## Microsoft documentation

- [BCP utility](https://learn.microsoft.com/sql/tools/bcp/bcp-utility)
- [Use Unicode native format](https://learn.microsoft.com/sql/relational-databases/import-export/use-unicode-native-format-to-import-or-export-data-sql-server)
- [Scripting with SMO](https://learn.microsoft.com/sql/relational-databases/server-management-objects-smo/tasks/scripting)
- [Metadata visibility](https://learn.microsoft.com/sql/relational-databases/security/metadata-visibility-configuration)
- [Transparent Data Encryption](https://learn.microsoft.com/sql/relational-databases/security/encryption/transparent-data-encryption)
- [Always Encrypted with BCP](https://learn.microsoft.com/sql/connect/odbc/using-always-encrypted-with-the-odbc-driver#bulk-copy-of-encrypted-columns)

## License

Licensed under the [MIT License](LICENSE).
