#requires -Version 5.1

<#
.SYNOPSIS
Exports a SQL Server database as a validated schema-and-BCP transfer package.

.DESCRIPTION
Runs a fail-closed source preflight, scripts the logical database schema with
SMO, exports each supported table with BCP Unicode-native format files, and
writes an integrity manifest plus a companion import script.

This is a logical migration package, not a transactionally consistent native
backup. Run it during a quiet or read-only window whenever possible.

.EXAMPLE
.\Export-BcpPackage.ps1 -ServerInstance 'SQL01' -Database 'LegacyApp' -PreflightOnly

.EXAMPLE
.\Export-BcpPackage.ps1 -ServerInstance 'SQL01' -Database 'LegacyApp' -OutputDirectory 'D:\Database-Transfers\LegacyApp'

.NOTES
Requires bcp.exe and either the SqlServer PowerShell module or SMO assemblies
from an installed copy of SQL Server Management Studio.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $ServerInstance,

    [Parameter(Mandatory = $true)]
    [string] $Database,

    [string] $OutputDirectory,

    [ValidateSet('Windows', 'Sql')]
    [string] $Authentication = 'Windows',

    [PSCredential] $Credential,

    [switch] $TrustServerCertificate,

    [string] $BcpPath = 'bcp.exe',

    [string[]] $AdditionalBcpArguments = @(),

    [ValidateSet('110', '120', '130', '140', '150', '160', '170')]
    [string] $TargetSqlServerVersion,

    [switch] $TablesOnly,

    [switch] $PreflightOnly,

    [switch] $AcknowledgeOmittedDatabaseKeys,

    [switch] $AcknowledgeBcpTransportSecurity,

    [switch] $AcknowledgeAmbiguousSequenceState,

    [switch] $AcknowledgeExternalDependencies
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Initialize-SmoRuntime {
    # Prefer the supported PowerShell module when it is already installed. If it
    # is not, reuse the SMO assemblies shipped with an existing SSMS install.
    # This fallback does not download, install, or register anything.
    $availableModule = Get-Module -ListAvailable -Name SqlServer | Select-Object -First 1
    if ($null -ne $availableModule) {
        Import-Module SqlServer -ErrorAction Stop
        return [pscustomobject]@{
            source = 'SqlServer PowerShell module'
            version = [string] ([Microsoft.SqlServer.Management.Smo.Server].Assembly.GetName().Version)
        }
    }

    try {
        $probe = New-Object Microsoft.SqlServer.Management.Smo.ScriptingOptions -ErrorAction Stop
        return [pscustomobject]@{
            source = 'already-loaded SMO assemblies'
            version = [string] $probe.GetType().Assembly.GetName().Version
        }
    }
    catch {
        # Continue with SSMS discovery.
    }

    $candidates = New-Object 'Collections.Generic.List[IO.FileInfo]'
    foreach ($programFilesRoot in @(
        [Environment]::GetFolderPath('ProgramFiles'),
        [Environment]::GetFolderPath('ProgramFilesX86')
    ) | Select-Object -Unique) {
        if ([string]::IsNullOrWhiteSpace($programFilesRoot)) {
            continue
        }
        foreach ($ssmsRoot in @(Get-ChildItem -Path (Join-Path $programFilesRoot 'Microsoft SQL Server Management Studio*') -Directory -ErrorAction SilentlyContinue)) {
            foreach ($candidate in @(Get-ChildItem -LiteralPath $ssmsRoot.FullName -Recurse -Filter 'Microsoft.SqlServer.Smo.dll' -File -ErrorAction SilentlyContinue)) {
                $candidates.Add($candidate)
            }
        }
    }

    $smoDll = $candidates |
        Sort-Object @{ Expression = { [version] $_.VersionInfo.FileVersion }; Descending = $true }, FullName |
        Select-Object -First 1
    if ($null -eq $smoDll) {
        throw @"
The Microsoft SqlServer PowerShell module was not found, and no SSMS SMO
assemblies were discovered. Install an organization-approved SqlServer module,
or install/run this kit from a machine that already has SQL Server Management
Studio and the SQL command-line utilities.
"@
    }

    $smoDirectory = $smoDll.DirectoryName
    $publicAssemblies = Join-Path $smoDirectory 'PublicAssemblies'
    foreach ($dependency in @(
        'Microsoft.Bcl.AsyncInterfaces.dll',
        'System.Buffers.dll',
        'System.Numerics.Vectors.dll',
        'System.Runtime.CompilerServices.Unsafe.dll',
        'System.Memory.dll',
        'System.Threading.Tasks.Extensions.dll',
        'System.Text.Encodings.Web.dll',
        'System.Text.Json.dll'
    )) {
        $dependencyPath = Join-Path $publicAssemblies $dependency
        if (Test-Path -LiteralPath $dependencyPath -PathType Leaf) {
            [void] [Reflection.Assembly]::LoadFrom($dependencyPath)
        }
    }
    # SSMS runs with binding redirects that powershell.exe does not inherit.
    # Resolve requests for an older strong-named dependency to the compatible
    # copy already loaded from SSMS (for example System.Text.Json).
    $script:SmoAssemblySearchPaths = @($publicAssemblies, $smoDirectory)
    $script:SmoAssemblyResolveHandler = [ResolveEventHandler] {
        param($Sender, $EventArgs)
        $requestedName = (New-Object Reflection.AssemblyName($EventArgs.Name)).Name
        $loadedAssembly = [AppDomain]::CurrentDomain.GetAssemblies() |
            Where-Object { $_.GetName().Name -eq $requestedName } |
            Sort-Object { $_.GetName().Version } -Descending |
            Select-Object -First 1
        if ($null -ne $loadedAssembly) {
            return $loadedAssembly
        }
        foreach ($searchPath in $script:SmoAssemblySearchPaths) {
            $candidatePath = Join-Path $searchPath ($requestedName + '.dll')
            if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
                return [Reflection.Assembly]::LoadFrom($candidatePath)
            }
        }
        return $null
    }
    [AppDomain]::CurrentDomain.add_AssemblyResolve($script:SmoAssemblyResolveHandler)
    foreach ($assemblyName in @(
        'Microsoft.SqlServer.ConnectionInfo.dll',
        'Microsoft.SqlServer.Management.Sdk.Sfc.dll',
        'Microsoft.SqlServer.Smo.dll',
        'Microsoft.SqlServer.SmoExtended.dll'
    )) {
        $assemblyPath = Join-Path $smoDirectory $assemblyName
        if (-not (Test-Path -LiteralPath $assemblyPath -PathType Leaf)) {
            throw "SSMS SMO dependency was not found: '$assemblyPath'."
        }
        [void] [Reflection.Assembly]::LoadFrom($assemblyPath)
    }

    $probe = New-Object Microsoft.SqlServer.Management.Smo.ScriptingOptions -ErrorAction Stop
    return [pscustomobject]@{
        source = "SSMS assemblies at $smoDirectory"
        version = [string] $probe.GetType().Assembly.GetName().Version
    }
}

function Quote-SqlIdentifier {
    param([Parameter(Mandatory = $true)][string] $Value)
    return '[' + $Value.Replace(']', ']]') + ']'
}

function ConvertTo-SqlStringLiteral {
    param([Parameter(Mandatory = $true)][string] $Value)
    return "N'" + $Value.Replace("'", "''") + "'"
}

function ConvertTo-PlainText {
    param([Parameter(Mandatory = $true)][Security.SecureString] $SecureString)

    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function New-SmoServerConnection {
    param(
        [Parameter(Mandatory = $true)][string] $Instance,
        [Parameter(Mandatory = $true)][string] $DatabaseName,
        [Parameter(Mandatory = $true)][string] $AuthMode,
        [PSCredential] $SqlCredential,
        [bool] $TrustCertificate
    )

    $connection = New-Object Microsoft.SqlServer.Management.Common.ServerConnection
    $connection.ServerInstance = $Instance
    $connection.DatabaseName = $DatabaseName
    $connection.ApplicationName = 'SQL Server BCP Transfer Export'
    $connection.StatementTimeout = 0
    $connection.ConnectTimeout = 30

    if ($connection.PSObject.Properties['EncryptConnection']) {
        $connection.EncryptConnection = $true
    }
    if ($connection.PSObject.Properties['TrustServerCertificate']) {
        $connection.TrustServerCertificate = $TrustCertificate
    }

    if ($AuthMode -eq 'Windows') {
        $connection.LoginSecure = $true
    }
    else {
        if ($null -eq $SqlCredential) {
            throw '-Credential is required when -Authentication Sql is used.'
        }
        $connection.LoginSecure = $false
        $connection.Login = $SqlCredential.UserName
        $connection.SecurePassword = $SqlCredential.Password
    }

    return $connection
}

function Get-DataTable {
    param(
        [Parameter(Mandatory = $true)] $Connection,
        [Parameter(Mandatory = $true)][string] $Query
    )

    $dataSet = $Connection.ExecuteWithResults($Query)
    if ($dataSet.Tables.Count -eq 0) {
        throw 'The metadata query did not return a result set.'
    }
    # PowerShell otherwise enumerates a DataTable into DataRow objects as it
    # crosses the function boundary, which makes callers' .Rows access fail.
    return ,$dataSet.Tables[0]
}

function Test-CatalogColumn {
    param(
        [Parameter(Mandatory = $true)] $Connection,
        [Parameter(Mandatory = $true)][string] $CatalogView,
        [Parameter(Mandatory = $true)][string] $ColumnName
    )

    $viewLiteral = ConvertTo-SqlStringLiteral $CatalogView
    $columnLiteral = ConvertTo-SqlStringLiteral $ColumnName
    $query = @"
SELECT CASE WHEN EXISTS
(
    SELECT 1
    FROM sys.all_columns
    WHERE object_id = OBJECT_ID($viewLiteral)
      AND name = $columnLiteral
)
THEN 1 ELSE 0 END;
"@
    return ([int] $Connection.ExecuteScalar($query)) -eq 1
}

function Test-CatalogObject {
    param(
        [Parameter(Mandatory = $true)] $Connection,
        [Parameter(Mandatory = $true)][string] $CatalogObject
    )

    $objectLiteral = ConvertTo-SqlStringLiteral $CatalogObject
    return ([int] $Connection.ExecuteScalar("SELECT CASE WHEN OBJECT_ID($objectLiteral) IS NULL THEN 0 ELSE 1 END;")) -eq 1
}

function Set-BooleanProperty {
    param(
        [Parameter(Mandatory = $true)] $Object,
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][bool] $Value,
        [switch] $Required
    )

    if ($null -eq $Object.PSObject.Properties[$Name]) {
        if ($Required) {
            throw "The installed SqlServer/SMO version does not support '$Name'. Update the SqlServer module."
        }
        return
    }
    $Object.$Name = $Value
}

function Get-StringSha256 {
    param([Parameter(Mandatory = $true)][string] $Value)

    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-SafeSlug {
    param([Parameter(Mandatory = $true)][string] $Value)

    $slug = $Value -replace '[^A-Za-z0-9._-]', '_'
    $slug = $slug.Trim(' ', '.', '_')
    if ([string]::IsNullOrWhiteSpace($slug)) {
        $slug = 'table'
    }
    if ($slug.Length -gt 60) {
        $slug = $slug.Substring(0, 60)
    }
    return $slug
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $Content,
        [bool] $Bom = $false
    )

    $encoding = New-Object Text.UTF8Encoding($Bom)
    [IO.File]::WriteAllText($Path, $Content, $encoding)
}

function Get-FileRecord {
    param(
        [Parameter(Mandatory = $true)][string] $PackageRoot,
        [Parameter(Mandatory = $true)][string] $RelativePath
    )

    $nativeRelativePath = $RelativePath.Replace('/', [IO.Path]::DirectorySeparatorChar)
    $fullPath = [IO.Path]::GetFullPath((Join-Path $PackageRoot $nativeRelativePath))
    $file = Get-Item -LiteralPath $fullPath
    $hash = Get-FileHash -LiteralPath $fullPath -Algorithm SHA256
    return [ordered]@{
        path = $RelativePath.Replace('\', '/')
        bytes = [string] $file.Length
        sha256 = $hash.Hash.ToLowerInvariant()
    }
}

function Repair-BcpXmlFormat {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]] $Columns
    )

    # BCP 15 can split a column name containing spaces and write the trailing
    # token as COLLATION in the generated XML. Reapply authoritative catalog
    # names/collations before using or hashing the format file.
    [xml] $document = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $namespaces = New-Object Xml.XmlNamespaceManager($document.NameTable)
    $namespaces.AddNamespace('b', 'http://schemas.microsoft.com/sqlserver/2004/bulkload/format')
    $fieldNodes = @($document.SelectNodes('/b:BCPFORMAT/b:RECORD/b:FIELD', $namespaces))
    $columnNodes = @($document.SelectNodes('/b:BCPFORMAT/b:ROW/b:COLUMN', $namespaces))
    if ($fieldNodes.Count -ne $Columns.Count -or $columnNodes.Count -ne $Columns.Count) {
        throw "BCP XML format column count does not match catalog metadata for '$Path'."
    }

    for ($index = 0; $index -lt $Columns.Count; $index++) {
        $columnNodes[$index].SetAttribute('NAME', [string] $Columns[$index].name)
        if ($fieldNodes[$index].HasAttribute('COLLATION')) {
            if ([string]::IsNullOrWhiteSpace([string] $Columns[$index].collation)) {
                throw "BCP emitted a collation attribute for non-collated column '$($Columns[$index].name)'."
            }
            $fieldNodes[$index].SetAttribute('COLLATION', [string] $Columns[$index].collation)
        }
    }

    $settings = New-Object Xml.XmlWriterSettings
    $settings.Encoding = New-Object Text.UTF8Encoding($false)
    $settings.Indent = $true
    $writer = [Xml.XmlWriter]::Create($Path, $settings)
    try {
        $document.Save($writer)
    }
    finally {
        $writer.Dispose()
    }
}

function Invoke-BcpCommand {
    param(
        [Parameter(Mandatory = $true)][string] $Executable,
        [Parameter(Mandatory = $true)][string[]] $Arguments,
        [Parameter(Mandatory = $true)][string] $LogPath,
        [Parameter(Mandatory = $true)][string] $Activity
    )

    Write-Host $Activity
    $lines = @(& $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() })
    $exitCode = $LASTEXITCODE

    $encoding = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllLines($LogPath, [string[]] $lines, $encoding)
    foreach ($line in $lines) {
        Write-Host "  $line"
    }

    if ($exitCode -ne 0) {
        throw "$Activity failed with bcp exit code $exitCode. See '$LogPath'."
    }
}

function New-SchemaScript {
    param(
        [Parameter(Mandatory = $true)] $DatabaseObject,
        [Parameter(Mandatory = $true)] $Connection,
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][bool] $OnlyTables,
        [string] $TargetVersion,
        [Parameter(Mandatory = $true)][hashtable] $SourceFacts
    )

    $transfer = New-Object Microsoft.SqlServer.Management.Smo.Transfer($DatabaseObject)
    $transfer.CopySchema = $true
    $transfer.CopyData = $false
    $transfer.CreateTargetDatabase = $false
    $transfer.CopyAllObjects = $false
    $transfer.PreserveLogins = $false
    if ($transfer.PSObject.Properties['PrefetchObjects']) {
        $transfer.PrefetchObjects = $true
    }

    foreach ($property in @(
        'CopyAllSchemas',
        'CopyAllDefaults',
        'CopyAllRules',
        'CopyAllSqlAssemblies',
        'CopyAllUserDefinedDataTypes',
        'CopyAllUserDefinedTableTypes',
        'CopyAllUserDefinedTypes',
        'CopyAllUserDefinedAggregates',
        'CopyAllXmlSchemaCollections',
        'CopyAllSequences',
        'CopyAllTables',
        'CopyAllFullTextCatalogs',
        'CopyAllFullTextStopLists',
        'CopyAllSearchPropertyLists'
    )) {
        $requiredProperty = $property -in @(
            'CopyAllSchemas',
            'CopyAllUserDefinedDataTypes',
            'CopyAllUserDefinedTableTypes',
            'CopyAllXmlSchemaCollections',
            'CopyAllSequences',
            'CopyAllTables',
            'CopyAllSearchPropertyLists'
        )
        Set-BooleanProperty -Object $transfer -Name $property -Value $true -Required:$requiredProperty
    }

    foreach ($property in @(
        'CopyAllViews',
        'CopyAllStoredProcedures',
        'CopyAllUserDefinedFunctions',
        'CopyAllSynonyms'
    )) {
        Set-BooleanProperty -Object $transfer -Name $property -Value (-not $OnlyTables)
    }

    foreach ($property in @(
        'CopyAllLogins',
        'CopyAllUsers',
        'CopyAllRoles',
        'CopyAllDatabaseTriggers',
        'CopyAllDatabaseScopedCredentials',
        'CopyAllColumnEncryptionKey',
        'CopyAllColumnMasterkey',
        'CopyAllExternalDataSources',
        'CopyAllExternalFileFormats',
        'CopyAllExternalLanguages',
        'CopyAllExternalLibraries',
        'CopyAllExternalStream',
        'CopyAllExternalStreamingJob',
        'CopyExternalTables',
        'CopyAllSecurityPolicies',
        'CopyAllPartitionFunctions',
        'CopyAllPartitionSchemes'
    )) {
        Set-BooleanProperty -Object $transfer -Name $property -Value $false
    }

    $options = $transfer.Options
    $options.ScriptSchema = $true
    $options.ScriptData = $false
    $options.WithDependencies = $true
    $options.ContinueScriptingOnError = $false
    $options.AllowSystemObjects = $false
    $options.PrimaryObject = $true
    $options.IncludeDatabaseContext = $false
    $options.ScriptBatchTerminator = $true
    $options.IncludeHeaders = $true
    $options.ScriptDrops = $false
    $options.IncludeIfNotExists = $false
    $options.SchemaQualify = $true
    $options.SchemaQualifyForeignKeysReferences = $true
    $options.DriAll = $true
    $options.DriIncludeSystemNames = $true
    $options.Indexes = $true
    $options.ClusteredIndexes = $true
    $options.NonClusteredIndexes = $true
    $options.XmlIndexes = $true
    $options.SpatialIndexes = $true
    $options.FullTextIndexes = $true
    $options.Triggers = $true
    $options.ExtendedProperties = $true
    $options.Bindings = $true
    $options.NoIdentities = $false
    $options.NoCollation = $false
    $options.NoFileGroup = $true
    $options.Permissions = $false
    $options.ScriptOwner = $false
    Set-BooleanProperty -Object $options -Name 'NoExecuteAs' -Value $false -Required

    Set-BooleanProperty -Object $options -Name 'ColumnStoreIndexes' -Value $true -Required
    Set-BooleanProperty -Object $options -Name 'Statistics' -Value $true -Required

    Set-BooleanProperty -Object $options -Name 'ChangeTracking' -Value $false
    foreach ($property in @('ScriptDataCompression', 'ScriptXmlCompression')) {
        Set-BooleanProperty -Object $options -Name $property -Value $true
    }

    if (-not [string]::IsNullOrWhiteSpace($TargetVersion)) {
        $enumType = [Microsoft.SqlServer.Management.Smo.SqlServerVersion]
        $enumName = "Version$TargetVersion"
        if (-not [Enum]::IsDefined($enumType, $enumName)) {
            throw "Installed SMO does not recognize target SQL Server version '$TargetVersion'. Update the SqlServer module or omit -TargetSqlServerVersion."
        }
        $options.TargetServerVersion = [Enum]::Parse($enumType, $enumName, $true)
    }

    # Buffer the complete script before writing so a scripting error cannot leave a plausible partial file.
    $scriptBatches = [string[]] $transfer.ScriptTransfer()
    $scopeDescription = if ($OnlyTables) { 'tables and table-related objects' } else { 'logical schema plus programmable objects' }
    $header = @"
-- SQL Server logical schema transfer
-- Generated UTC: $([DateTime]::UtcNow.ToString('o'))
-- Source instance: $($SourceFacts.serverInstance)
-- Source database: $($SourceFacts.database)
-- Product version: $($SourceFacts.productVersion)
-- Edition: $($SourceFacts.edition)
-- Compatibility level: $($SourceFacts.compatibilityLevel)
-- Database collation: $($SourceFacts.collation)
-- Scope: $scopeDescription
--
-- Run this against a NEW, EMPTY target database. The receiving team creates the
-- database so target file paths, filegroups, collation, edition, and security are
-- deliberate. This script omits logins, users, roles, grants, credentials,
-- database DDL triggers, external objects, and encryption keys/certificates.
"@

    # ScriptBatchTerminator is honored only when SMO writes directly to a file.
    # ScriptTransfer() returns separate batches, so delimit them explicitly.
    $content = $header.TrimEnd() + "`r`n`r`n" + ($scriptBatches -join "`r`nGO`r`n") + "`r`nGO`r`n"
    Write-Utf8File -Path $Path -Content $content -Bom $true
}

function Add-NamesFromQuery {
    param(
        [Parameter(Mandatory = $true)] $Connection,
        [Parameter(Mandatory = $true)][string] $Query,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.Generic.List[string]] $Destination,
        [Parameter(Mandatory = $true)][string] $Prefix
    )

    $rows = Get-DataTable -Connection $Connection -Query $Query
    foreach ($row in $rows.Rows) {
        $Destination.Add("$Prefix$($row.object_name)")
    }
}

if ($Authentication -eq 'Sql' -and $null -eq $Credential) {
    throw '-Credential is required when -Authentication Sql is used.'
}

$smoRuntime = Initialize-SmoRuntime
Write-Host "SMO runtime: $($smoRuntime.source) (version $($smoRuntime.version))."

$bcpCommand = Get-Command $BcpPath -ErrorAction Stop
$bcpExecutable = $bcpCommand.Source
if ([string]::IsNullOrWhiteSpace($bcpExecutable)) {
    $bcpExecutable = $bcpCommand.Path
}

$bcpVersionLines = @(& $bcpExecutable -v 2>&1 | ForEach-Object { $_.ToString() })
$bcpVersionExitCode = $LASTEXITCODE
if ($bcpVersionExitCode -ne 0) {
    throw "Unable to run '$bcpExecutable -v'."
}
$bcpVersion = ($bcpVersionLines -join ' ').Trim()
$bcpVersionMatch = [regex]::Match($bcpVersion, '(?i)Version:\s*(\d+)')
$bcpMajorVersion = if ($bcpVersionMatch.Success) { [int] $bcpVersionMatch.Groups[1].Value } else { 0 }
$automaticBcpSecurityArguments = @()
if ($bcpMajorVersion -ge 18) {
    # BCP 18 exposes client-side TLS controls. Require encrypted transport and
    # use -u only when the caller explicitly accepts an unvalidated certificate.
    $automaticBcpSecurityArguments += '-Ym'
    if ($TrustServerCertificate) {
        $automaticBcpSecurityArguments += '-u'
    }
}
elseif (-not $PreflightOnly) {
    if (-not $AcknowledgeBcpTransportSecurity) {
        throw @"
This bcp version does not expose the BCP 18 client TLS switches. Confirm that the
source SQL Server forces encrypted connections (or use an organization-approved
encrypted connection configuration), then rerun with
-AcknowledgeBcpTransportSecurity. -TrustServerCertificate affects SMO only on
this older BCP version.
"@
    }
    Write-Warning 'BCP transport security is controlled outside this script for BCP versions before 18; that configuration was explicitly acknowledged.'
}

$connection = $null
$server = $null
$bcpPassword = $null
$bcpAuthArguments = $null
$bcpCommonArguments = $null
$formatArguments = $null
$exportArguments = $null
try {
    $connection = New-SmoServerConnection -Instance $ServerInstance -DatabaseName $Database -AuthMode $Authentication -SqlCredential $Credential -TrustCertificate ([bool] $TrustServerCertificate)
    $server = New-Object Microsoft.SqlServer.Management.Smo.Server($connection)
    $databaseObject = $server.Databases[$Database]
    if ($null -eq $databaseObject) {
        throw "Database '$Database' is not visible or accessible on '$ServerInstance'."
    }

    # Force connection and gather source facts.
    $sourceFacts = [ordered]@{
        serverInstance = $ServerInstance
        database = $Database
        productVersion = [string] $connection.ExecuteScalar("SELECT CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion'));")
        productMajorVersion = [string] $connection.ExecuteScalar("SELECT CONVERT(nvarchar(20), SERVERPROPERTY('ProductMajorVersion'));")
        edition = [string] $connection.ExecuteScalar("SELECT CONVERT(nvarchar(128), SERVERPROPERTY('Edition'));")
        compatibilityLevel = [string] $databaseObject.CompatibilityLevel
        collation = [string] $databaseObject.Collation
        tdeIndicator = ([int] $connection.ExecuteScalar('SELECT is_encrypted FROM sys.databases WHERE database_id = DB_ID();')) -eq 1
        tdeState = 'unknown (insufficient permission or not reported)'
    }

    try {
        $tdeStateValue = $connection.ExecuteScalar('SELECT TOP (1) encryption_state FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID();')
        if ($null -ne $tdeStateValue -and $tdeStateValue -ne [DBNull]::Value) {
            $sourceFacts.tdeState = [string] $tdeStateValue
        }
    }
    catch {
        # The DMV needs server-state permission; the database-level indicator above is enough for this transfer.
    }

    $fatalIssues = New-Object 'Collections.Generic.List[string]'
    $warnings = New-Object 'Collections.Generic.List[string]'

    $hasViewDefinition = [int] $connection.ExecuteScalar("SELECT HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION');")
    if ($hasViewDefinition -ne 1) {
        $fatalIssues.Add("Database VIEW DEFINITION is required to prove the schema export is complete. Ask for a temporary database-level GRANT VIEW DEFINITION to your database user.")
    }

    $tableQuery = @"
SELECT
    t.object_id,
    s.name AS schema_name,
    t.name AS table_name,
    CONVERT(nvarchar(33), t.modify_date, 126) AS modify_date,
    CONVERT(int, HAS_PERMS_BY_NAME(QUOTENAME(s.name) + N'.' + QUOTENAME(t.name), 'OBJECT', 'SELECT')) AS can_select,
    CONVERT(bit, CASE WHEN EXISTS (SELECT 1 FROM sys.identity_columns AS ic WHERE ic.object_id = t.object_id) THEN 1 ELSE 0 END) AS has_identity,
    CONVERT(bit, CASE WHEN EXISTS (SELECT 1 FROM sys.columns AS c WHERE c.object_id = t.object_id AND c.is_computed = 1) THEN 1 ELSE 0 END) AS has_computed,
    CONVERT(bit, CASE WHEN EXISTS (SELECT 1 FROM sys.columns AS c JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id WHERE c.object_id = t.object_id AND ty.name IN (N'rowversion', N'timestamp')) THEN 1 ELSE 0 END) AS has_rowversion
FROM sys.tables AS t
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0
  -- SSMS Database Diagrams support data is design-tool metadata. SMO omits
  -- this table from the portable schema script, so it must not be presented
  -- to the importer as an application table.
  AND NOT (s.name = N'dbo' AND t.name = N'sysdiagrams')
ORDER BY s.name, t.name;
"@
    $tableRows = Get-DataTable -Connection $connection -Query $tableQuery
    if ($tableRows.Rows.Count -eq 0) {
        $fatalIssues.Add('No user tables are visible. The database may be empty or metadata permissions may be incomplete.')
    }
    foreach ($row in $tableRows.Rows) {
        $bcpIdentifier = [string] $row.schema_name + '.' + [string] $row.table_name
        if ([string] $row.schema_name -match '[\.\"]' -or [string] $row.table_name -match '[\.\"]') {
            $fatalIssues.Add("BCP cannot safely address a schema/table name containing a dot or double quote: $bcpIdentifier.")
        }
        if ([string] $row.schema_name -match '[^\x20-\x7E]' -or [string] $row.table_name -match '[^\x20-\x7E]') {
            $fatalIssues.Add("This BCP transfer requires ASCII schema/table identifiers even though table data is Unicode-native: $bcpIdentifier.")
        }
        if ([int] $row.can_select -ne 1) {
            $fatalIssues.Add("Missing SELECT permission on $($row.schema_name).$($row.table_name).")
        }
        if ([bool] $row.has_computed) {
            $warnings.Add("$($row.schema_name).$($row.table_name) has computed columns; SQL Server recalculates them during import.")
        }
        if ([bool] $row.has_rowversion) {
            $warnings.Add("$($row.schema_name).$($row.table_name) has rowversion/timestamp columns; SQL Server generates new values during import.")
        }
    }

    if ($hasViewDefinition -ne 1) {
        throw ("Preflight stopped the export:`r`n - " + ($fatalIssues -join "`r`n - "))
    }

    if ($sourceFacts.tdeIndicator) {
        $warnings.Add('The database reports encryption at rest (normally TDE). BCP reads logical values, so the exported files are not TDE-encrypted.')
    }

    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.columns' -ColumnName 'encryption_type') {
        $alwaysEncryptedRows = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) + N'.' + QUOTENAME(c.name) AS object_name
FROM sys.tables AS t
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
JOIN sys.columns AS c ON c.object_id = t.object_id
WHERE c.encryption_type IS NOT NULL
ORDER BY s.name, t.name, c.column_id;
"@
        foreach ($row in $alwaysEncryptedRows.Rows) {
            $fatalIssues.Add("Always Encrypted column requires a key-aware migration plan: $($row.object_name).")
        }
    }

    $encryptedModules = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(o.name) AS object_name
FROM sys.sql_modules AS m
JOIN sys.objects AS o ON o.object_id = m.object_id
JOIN sys.schemas AS s ON s.schema_id = o.schema_id
WHERE o.is_ms_shipped = 0
  AND m.definition IS NULL
ORDER BY s.name, o.name;
"@
    foreach ($row in $encryptedModules.Rows) {
        $fatalIssues.Add("Module created WITH ENCRYPTION cannot be scripted: $($row.object_name). Obtain its source from version control or the application owner.")
    }

    $applicationEncryptionModules = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(o.name) AS object_name
FROM sys.sql_modules AS m
JOIN sys.objects AS o ON o.object_id = m.object_id
JOIN sys.schemas AS s ON s.schema_id = o.schema_id
WHERE o.is_ms_shipped = 0
  AND
  (
      m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%EncryptByKey%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%DecryptByKey%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%DecryptByKeyAutoCert%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%DecryptByKeyAutoAsymKey%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%EncryptByCert%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%DecryptByCert%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%EncryptByAsymKey%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%DecryptByAsymKey%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%EncryptByPassPhrase%'
      OR m.definition COLLATE Latin1_General_100_CI_AS LIKE N'%DecryptByPassPhrase%'
  )
ORDER BY s.name, o.name;
"@
    foreach ($row in $applicationEncryptionModules.Rows) {
        $fatalIssues.Add("Possible application/column encryption is referenced by $($row.object_name). BCP would normally move ciphertext but this package intentionally omits its keys/certificates.")
    }

    $visibleKeyCount = [int] $connection.ExecuteScalar(@"
SELECT
    (SELECT COUNT(*) FROM sys.symmetric_keys WHERE name <> N'##MS_DatabaseMasterKey##')
  + (SELECT COUNT(*) FROM sys.certificates WHERE name NOT LIKE N'##MS_%')
  + (SELECT COUNT(*) FROM sys.asymmetric_keys WHERE name NOT LIKE N'##MS_%');
"@)
    if ($visibleKeyCount -gt 0 -and $applicationEncryptionModules.Rows.Count -eq 0) {
        if (-not $AcknowledgeOmittedDatabaseKeys) {
            $fatalIssues.Add("$visibleKeyCount user symmetric key/certificate/asymmetric-key object(s) are visible. They are omitted and could protect application data. Have the key owner review them, or rerun with -AcknowledgeOmittedDatabaseKeys only after confirming the table export remains usable.")
        }
        else {
            $warnings.Add("$visibleKeyCount user key/certificate object(s) are visible and will be omitted; their omission was explicitly acknowledged.")
        }
    }

    $executeAsRows = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(o.name) AS object_name,
       USER_NAME(m.execute_as_principal_id) AS principal_name
FROM sys.sql_modules AS m
JOIN sys.objects AS o ON o.object_id = m.object_id
JOIN sys.schemas AS s ON s.schema_id = o.schema_id
WHERE o.is_ms_shipped = 0
  AND m.execute_as_principal_id > 0
  -- dbo exists in every database and maps to the target database owner; it
  -- does not require migration of a source database user. SSMS Database
  -- Diagrams support objects commonly use this explicit execution context.
  AND m.execute_as_principal_id <> DATABASE_PRINCIPAL_ID(N'dbo')
UNION ALL
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(o.name) AS object_name,
       USER_NAME(m.execute_as_principal_id) AS principal_name
FROM sys.assembly_modules AS m
JOIN sys.objects AS o ON o.object_id = m.object_id
JOIN sys.schemas AS s ON s.schema_id = o.schema_id
WHERE o.is_ms_shipped = 0
  AND m.execute_as_principal_id > 0
  AND m.execute_as_principal_id <> DATABASE_PRINCIPAL_ID(N'dbo')
ORDER BY object_name, principal_name;
"@
    foreach ($row in $executeAsRows.Rows) {
        $fatalIssues.Add("Module $($row.object_name) uses EXECUTE AS '$($row.principal_name)', but users are intentionally omitted. The receiving team must choose a target principal mapping.")
    }

    if (Test-CatalogObject -Connection $connection -CatalogObject 'sys.masked_columns') {
        $maskedRows = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) + N'.' + QUOTENAME(c.name) AS object_name
FROM sys.masked_columns AS c
JOIN sys.tables AS t ON t.object_id = c.object_id
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE c.is_masked = 1
ORDER BY s.name, t.name, c.column_id;
"@
        if ($maskedRows.Rows.Count -gt 0) {
            $hasDatabaseUnmask = [int] $connection.ExecuteScalar("SELECT HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'UNMASK');")
            if ($hasDatabaseUnmask -ne 1) {
                foreach ($row in $maskedRows.Rows) {
                    $fatalIssues.Add("Dynamic Data Masking may export masked rather than original values: $($row.object_name). Database-level UNMASK was not detected.")
                }
            }
            else {
                $warnings.Add("Dynamic Data Masking is configured, but database-level UNMASK is present. Confirm exported values are appropriately protected.")
            }
        }
    }

    if (Test-CatalogObject -Connection $connection -CatalogObject 'sys.security_predicates') {
        $rlsRows = Get-DataTable -Connection $connection -Query @"
SELECT DISTINCT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.security_predicates AS sp
JOIN sys.security_policies AS p ON p.object_id = sp.object_id
JOIN sys.tables AS t ON t.object_id = sp.target_object_id
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
ORDER BY object_name;
"@
        foreach ($row in $rlsRows.Rows) {
            $fatalIssues.Add("Row-level security policy requires an explicit migration plan and can silently filter an enabled-policy export: $($row.object_name).")
        }
    }

    if (Test-CatalogObject -Connection $connection -CatalogObject 'sys.change_tracking_tables') {
        $changeTrackingCount = [int] $connection.ExecuteScalar('SELECT COUNT(*) FROM sys.change_tracking_tables;')
        if ($changeTrackingCount -gt 0) {
            $warnings.Add("Change Tracking is enabled on $changeTrackingCount table(s). Its database/table configuration and retained change history are intentionally omitted from this staging transfer.")
        }
    }

    $legacyLobDefaultRows = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) + N'.' + QUOTENAME(c.name) AS object_name
FROM sys.tables AS t
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
JOIN sys.columns AS c ON c.object_id = t.object_id
JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
WHERE t.is_ms_shipped = 0
  AND ty.name IN (N'text', N'ntext', N'image')
  AND (c.default_object_id <> 0 OR EXISTS
      (SELECT 1 FROM sys.columns AS c2 WHERE c2.object_id = c.object_id AND c2.column_id = c.column_id AND c2.default_object_id <> 0));
"@
    foreach ($row in $legacyLobDefaultRows.Rows) {
        $fatalIssues.Add("BCP cannot generically import legacy text/ntext/image column with a DEFAULT: $($row.object_name). Remove/defer the default or modernize the type before packaging.")
    }

    if (Test-CatalogObject -Connection $connection -CatalogObject 'sys.service_queues') {
        $brokerObjectCount = [int] $connection.ExecuteScalar(@"
SELECT
    (SELECT COUNT(*) FROM sys.service_queues WHERE is_ms_shipped = 0)
  + (SELECT COUNT(*) FROM sys.services WHERE name NOT LIKE N'http://schemas.microsoft.com/SQL/%' AND name NOT LIKE N'https://schemas.microsoft.com/SQL/%')
  + (SELECT COUNT(*) FROM sys.service_contracts WHERE name <> N'DEFAULT' AND name NOT LIKE N'http://schemas.microsoft.com/SQL/%' AND name NOT LIKE N'https://schemas.microsoft.com/SQL/%')
  + (SELECT COUNT(*) FROM sys.service_message_types WHERE name <> N'DEFAULT' AND name NOT LIKE N'http://schemas.microsoft.com/SQL/%' AND name NOT LIKE N'https://schemas.microsoft.com/SQL/%')
  + (SELECT COUNT(*) FROM sys.routes WHERE name <> N'AutoCreatedLocal');
"@)
        if ($brokerObjectCount -gt 0) {
            $fatalIssues.Add("Service Broker application objects are present ($brokerObjectCount catalog entries). Queues, contracts, services, routes, and queued messages require a dedicated migration plan.")
        }
    }

    $externalDependencyRows = Get-DataTable -Connection $connection -Query @"
SELECT DISTINCT QUOTENAME(OBJECT_SCHEMA_NAME(d.referencing_id)) + N'.' + QUOTENAME(OBJECT_NAME(d.referencing_id)) AS object_name
FROM sys.sql_expression_dependencies AS d
WHERE d.referenced_database_name IS NOT NULL OR d.referenced_server_name IS NOT NULL
UNION
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(sn.name)
FROM sys.synonyms AS sn
JOIN sys.schemas AS s ON s.schema_id = sn.schema_id
WHERE PARSENAME(sn.base_object_name, 3) IS NOT NULL OR PARSENAME(sn.base_object_name, 4) IS NOT NULL
ORDER BY object_name;
"@
    if ($externalDependencyRows.Rows.Count -gt 0) {
        if (-not $AcknowledgeExternalDependencies) {
            foreach ($row in $externalDependencyRows.Rows) {
                $fatalIssues.Add("Cross-database/server dependency needs a target mapping review: $($row.object_name). Rerun with -AcknowledgeExternalDependencies only after documenting the receiver mapping.")
            }
        }
        else {
            $warnings.Add("$($externalDependencyRows.Rows.Count) cross-database/server dependency object(s) were explicitly acknowledged; the receiving team must map them away from unintended source/production resources.")
        }
    }

    $columnStoreRows = Get-DataTable -Connection $connection -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) + N'.' + QUOTENAME(i.name) AS object_name
FROM sys.indexes AS i
JOIN sys.tables AS t ON t.object_id = i.object_id
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0 AND i.type IN (5, 6)
ORDER BY s.name, t.name, i.name;
"@
    if ($columnStoreRows.Rows.Count -gt 0) {
        $scriptingOptionsProbe = New-Object Microsoft.SqlServer.Management.Smo.ScriptingOptions
        if ($null -eq $scriptingOptionsProbe.PSObject.Properties['ColumnStoreIndexes']) {
            foreach ($row in $columnStoreRows.Rows) {
                $fatalIssues.Add("Installed SMO cannot script source columnstore index $($row.object_name). Update the SqlServer PowerShell module.")
            }
        }
    }

    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.tables' -ColumnName 'temporal_type') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'Temporal/system-versioned table needs a dedicated migration path: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0 AND t.temporal_type <> 0;
"@
    }
    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.tables' -ColumnName 'is_memory_optimized') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'Memory-optimized table is not supported by this portable package: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0 AND t.is_memory_optimized = 1;
"@
    }
    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.tables' -ColumnName 'is_filetable') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'FileTable is not supported by this portable package: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0 AND t.is_filetable = 1;
"@
    }
    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.tables' -ColumnName 'is_node') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'Graph table is not supported by this generic package: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0 AND (t.is_node = 1 OR t.is_edge = 1);
"@
    }
    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.tables' -ColumnName 'ledger_type') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'Ledger table needs a dedicated migration path: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.tables AS t JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0 AND t.ledger_type <> 0;
"@
    }
    if (Test-CatalogColumn -Connection $connection -CatalogView 'sys.columns' -ColumnName 'is_filestream') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'FILESTREAM column is not supported by this package: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) + N'.' + QUOTENAME(c.name) AS object_name
FROM sys.tables AS t
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
JOIN sys.columns AS c ON c.object_id = t.object_id
WHERE t.is_ms_shipped = 0 AND c.is_filestream = 1;
"@
    }
    if (Test-CatalogObject -Connection $connection -CatalogObject 'sys.external_tables') {
        Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'External table is intentionally excluded: ' -Query @"
SELECT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) AS object_name
FROM sys.external_tables AS t JOIN sys.schemas AS s ON s.schema_id = t.schema_id;
"@
    }

    Add-NamesFromQuery -Connection $connection -Destination $fatalIssues -Prefix 'Partitioned index is not portable without target filegroup design: ' -Query @"
SELECT DISTINCT QUOTENAME(s.name) + N'.' + QUOTENAME(t.name) + N'.' + QUOTENAME(i.name) AS object_name
FROM sys.tables AS t
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
JOIN sys.indexes AS i ON i.object_id = t.object_id
JOIN sys.data_spaces AS ds ON ds.data_space_id = i.data_space_id
WHERE t.is_ms_shipped = 0 AND ds.type = N'PS';
"@

    $sequenceStates = @()
    $sequenceStateQuery = $null
    $lastUsedMetadataAvailable = $false
    $sequenceDefinitionSnapshot = @{}
    if (Test-CatalogObject -Connection $connection -CatalogObject 'sys.sequences') {
        $lastUsedExpression = 'CAST(NULL AS sql_variant)'
        $lastUsedMetadataAvailable = Test-CatalogColumn -Connection $connection -CatalogView 'sys.sequences' -ColumnName 'last_used_value'
        if ($lastUsedMetadataAvailable) {
            $lastUsedExpression = 'seq.last_used_value'
        }
        $sequenceStateQuery = @"
SELECT
    s.name AS schema_name,
    seq.name AS sequence_name,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), seq.start_value)) AS start_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), seq.current_value)) AS current_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), seq.increment)) AS increment_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), seq.minimum_value)) AS minimum_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), seq.maximum_value)) AS maximum_value,
    ty.name AS data_type,
    SCHEMA_NAME(ty.schema_id) AS data_type_schema,
    CONVERT(nvarchar(20), seq.precision) AS precision_value,
    CONVERT(nvarchar(20), seq.scale) AS scale_value,
    CONVERT(nvarchar(100), seq.cache_size) AS cache_size,
    CONVERT(bit, seq.is_cached) AS is_cached,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), $lastUsedExpression)) AS last_used_value,
    CONVERT(bit, seq.is_cycling) AS is_cycling,
    CONVERT(bit, seq.is_exhausted) AS is_exhausted
FROM sys.sequences AS seq
JOIN sys.schemas AS s ON s.schema_id = seq.schema_id
JOIN sys.types AS ty ON ty.user_type_id = seq.user_type_id
ORDER BY s.name, seq.name;
"@
        $sequenceRows = Get-DataTable -Connection $connection -Query $sequenceStateQuery
        $sequenceStates = @($sequenceRows.Rows | ForEach-Object {
            [ordered]@{
                schema = [string] $_.schema_name
                name = [string] $_.sequence_name
                startValue = [string] $_.start_value
                currentValue = [string] $_.current_value
                increment = [string] $_.increment_value
                minimumValue = [string] $_.minimum_value
                maximumValue = [string] $_.maximum_value
                dataType = [string] $_.data_type
                dataTypeSchema = [string] $_.data_type_schema
                precision = [string] $_.precision_value
                scale = [string] $_.scale_value
                cacheSize = if ($_.cache_size -eq [DBNull]::Value) { $null } else { [string] $_.cache_size }
                cached = [bool] $_.is_cached
                lastUsedValue = if ($_.last_used_value -eq [DBNull]::Value) { $null } else { [string] $_.last_used_value }
                lastUsedMetadataAvailable = [bool] $lastUsedMetadataAvailable
                ambiguousStateAcknowledged = [bool] $AcknowledgeAmbiguousSequenceState
                cycling = [bool] $_.is_cycling
                exhausted = [bool] $_.is_exhausted
            }
        })
        foreach ($sequence in $sequenceStates) {
            $sequenceDefinitionSnapshot[([string] $sequence.schema + [char] 31 + [string] $sequence.name)] =
                ([string] $sequence.startValue + '|' + [string] $sequence.increment + '|' + [string] $sequence.minimumValue + '|' + [string] $sequence.maximumValue + '|' + [string] $sequence.cycling + '|' + [string] $sequence.dataTypeSchema + '.' + [string] $sequence.dataType + '|' + [string] $sequence.precision + '|' + [string] $sequence.scale + '|' + [string] $sequence.cached + '|' + [string] $sequence.cacheSize)
        }
        foreach ($sequence in $sequenceStates) {
            if ([bool] $sequence.exhausted) {
                $fatalIssues.Add("Exhausted non-cycling sequence needs a dedicated state-preservation plan: $($sequence.schema).$($sequence.name).")
            }
        }
        if ($sequenceStates.Count -gt 0) {
            $warnings.Add("$($sequenceStates.Count) sequence object(s) will have their next value restored from catalog state during import.")
            if (-not $lastUsedMetadataAvailable) {
                if (-not $AcknowledgeAmbiguousSequenceState) {
                    $fatalIssues.Add('This SQL Server version does not expose sequence last_used_value, so never-used sequence state cannot be distinguished safely. Rerun with -AcknowledgeAmbiguousSequenceState only if possibly skipping a never-used START WITH value is acceptable.')
                }
                else {
                    $warnings.Add('This SQL Server version does not expose sequence last_used_value. Its ambiguity was acknowledged; the importer conservatively advances each sequence from current_value, so a never-used sequence can skip its START WITH value.')
                }
            }
            else {
                foreach ($sequence in $sequenceStates) {
                    if ($null -eq $sequence.lastUsedValue -and [string] $sequence.currentValue -eq [string] $sequence.startValue) {
                        if (-not $AcknowledgeAmbiguousSequenceState) {
                            $fatalIssues.Add("Sequence $($sequence.schema).$($sequence.name) has an ambiguous never-used versus one-value range-allocation state. Rerun with -AcknowledgeAmbiguousSequenceState only after accepting possible next-value reuse/skip risk.")
                        }
                        else {
                            $warnings.Add("Ambiguous sequence state was acknowledged for $($sequence.schema).$($sequence.name); verify its next value with the application owner after import.")
                        }
                    }
                }
            }
        }
    }

    Write-Host ''
    Write-Host "Preflight: $($tableRows.Rows.Count) user table(s) visible."
    Write-Host "Source: SQL Server $($sourceFacts.productVersion), $($sourceFacts.edition), compatibility $($sourceFacts.compatibilityLevel)."
    Write-Host "Encryption-at-rest indicator: $($sourceFacts.tdeIndicator); TDE state: $($sourceFacts.tdeState)."
    foreach ($warning in $warnings) {
        Write-Warning $warning
    }

    if ($fatalIssues.Count -gt 0) {
        $message = "Preflight stopped the export:`r`n - " + ($fatalIssues -join "`r`n - ")
        throw $message
    }

    if ($PreflightOnly) {
        Write-Host 'Preflight passed. No files were written.'
        return
    }

    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        $databaseSlug = Get-SafeSlug $Database
        $OutputDirectory = Join-Path (Get-Location) ("{0}-bcp-transfer-{1}" -f $databaseSlug, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    }
    $packageRoot = [IO.Path]::GetFullPath($OutputDirectory)
    if (Test-Path -LiteralPath $packageRoot) {
        $existing = @(Get-ChildItem -LiteralPath $packageRoot -Force)
        if ($existing.Count -gt 0) {
            throw "Output directory '$packageRoot' is not empty. Choose a new directory so no prior package can be overwritten."
        }
    }
    else {
        [IO.Directory]::CreateDirectory($packageRoot) | Out-Null
    }

    foreach ($relativeDirectory in @('data', 'format', 'logs\export', 'scripts')) {
        [IO.Directory]::CreateDirectory((Join-Path $packageRoot $relativeDirectory)) | Out-Null
    }

    $incompleteMarker = Join-Path $packageRoot 'EXPORT-INCOMPLETE.txt'
    Write-Utf8File -Path $incompleteMarker -Content "This package is incomplete. Do not import it unless this marker is absent and manifest.json exists.`r`n" -Bom $false

    $companionImport = Join-Path $PSScriptRoot 'Import-BcpPackage.ps1'
    $companionReadme = Join-Path $PSScriptRoot 'PACKAGE-README.md'
    if (-not (Test-Path -LiteralPath $companionImport)) {
        throw "Companion importer not found: '$companionImport'. Keep the supplied files together."
    }
    if (-not (Test-Path -LiteralPath $companionReadme)) {
        throw "Package README not found: '$companionReadme'. Keep the supplied files together."
    }
    Copy-Item -LiteralPath $companionImport -Destination (Join-Path $packageRoot 'scripts\Import-BcpPackage.ps1')
    Copy-Item -LiteralPath $companionReadme -Destination (Join-Path $packageRoot 'README.md')

    $schemaPath = Join-Path $packageRoot 'schema.sql'
    Write-Host 'Scripting logical schema with SMO...'
    New-SchemaScript -DatabaseObject $databaseObject -Connection $connection -Path $schemaPath -OnlyTables ([bool] $TablesOnly) -TargetVersion $TargetSqlServerVersion -SourceFacts $sourceFacts

    if ($Authentication -eq 'Sql') {
        $bcpPassword = ConvertTo-PlainText $Credential.Password
        $bcpAuthArguments = @('-U', $Credential.UserName, '-P', $bcpPassword)
    }
    else {
        $bcpAuthArguments = @('-T')
    }
    $bcpCommonArguments = @('-S', $ServerInstance, '-d', $Database, '-q') + $automaticBcpSecurityArguments + $AdditionalBcpArguments + $bcpAuthArguments

    $tableManifest = New-Object 'Collections.Generic.List[object]'
    $sourceIdentitySnapshots = @{}
    $ordinal = 0
    foreach ($tableRow in $tableRows.Rows) {
        $ordinal++
        $schemaName = [string] $tableRow.schema_name
        $tableName = [string] $tableRow.table_name
        $objectId = [int] $tableRow.object_id
        $qualifiedName = (Quote-SqlIdentifier $schemaName) + '.' + (Quote-SqlIdentifier $tableName)
        $bcpTableName = $schemaName + '.' + $tableName
        $keyHash = Get-StringSha256 ($schemaName + [char] 31 + $tableName)
        $slug = Get-SafeSlug ($schemaName + '-' + $tableName)
        $fileKey = '{0:D5}_{1}_{2}' -f $ordinal, $slug, $keyHash.Substring(0, 16)

        $dataRelative = "data/$fileKey.bcp"
        $formatRelative = "format/$fileKey.xml"
        $formatLogRelative = "logs/export/$fileKey-format.log"
        $exportLogRelative = "logs/export/$fileKey-export.log"
        $errorRelative = "logs/export/$fileKey-errors.bcp"
        $dataPath = Join-Path $packageRoot $dataRelative.Replace('/', '\')
        $formatPath = Join-Path $packageRoot $formatRelative.Replace('/', '\')
        $formatLogPath = Join-Path $packageRoot $formatLogRelative.Replace('/', '\')
        $exportLogPath = Join-Path $packageRoot $exportLogRelative.Replace('/', '\')
        $errorPath = Join-Path $packageRoot $errorRelative.Replace('/', '\')

        if ($dataPath.Length -gt 250 -or $formatPath.Length -gt 250) {
            throw "The package path is too long for reliable bcp use. Choose a shorter -OutputDirectory. Problem table: $qualifiedName"
        }

        Write-Host ''
        Write-Host "[$ordinal/$($tableRows.Rows.Count)] $qualifiedName"
        $rowCountBefore = [string] $connection.ExecuteScalar("SELECT COUNT_BIG(*) FROM $qualifiedName;")

        $columnRows = Get-DataTable -Connection $connection -Query @"
SELECT
    ROW_NUMBER() OVER (ORDER BY c.column_id) AS bcp_ordinal,
    c.name AS column_name,
    SCHEMA_NAME(ty.schema_id) AS type_schema,
    ty.name AS type_name,
    c.max_length,
    c.precision,
    c.scale,
    c.collation_name,
    CONVERT(bit, c.is_nullable) AS is_nullable,
    CONVERT(bit, c.is_identity) AS is_identity,
    CONVERT(bit, c.is_computed) AS is_computed,
    CONVERT(bit, c.is_sparse) AS is_sparse,
    CONVERT(bit, c.is_column_set) AS is_column_set,
    CONVERT(bit, c.is_ansi_padded) AS is_ansi_padded,
    CONVERT(bit, c.is_rowguidcol) AS is_rowguidcol,
    CONVERT(bit, CASE WHEN cc.is_persisted = 1 THEN 1 ELSE 0 END) AS is_persisted
FROM sys.columns AS c
JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
LEFT JOIN sys.computed_columns AS cc ON cc.object_id = c.object_id AND cc.column_id = c.column_id
WHERE c.object_id = $objectId
ORDER BY c.column_id;
"@
        $columns = @($columnRows.Rows | ForEach-Object {
            [ordered]@{
                ordinal = [int] $_.bcp_ordinal
                name = [string] $_.column_name
                typeSchema = [string] $_.type_schema
                typeName = [string] $_.type_name
                maxLength = [string] $_.max_length
                precision = [string] $_.precision
                scale = [string] $_.scale
                collation = if ($_.collation_name -eq [DBNull]::Value) { $null } else { [string] $_.collation_name }
                nullable = [bool] $_.is_nullable
                identity = [bool] $_.is_identity
                computed = [bool] $_.is_computed
                sparse = [bool] $_.is_sparse
                columnSet = [bool] $_.is_column_set
                ansiPadded = [bool] $_.is_ansi_padded
                rowGuidCol = [bool] $_.is_rowguidcol
                persisted = [bool] $_.is_persisted
            }
        })

        $qualifiedNameLiteral = ConvertTo-SqlStringLiteral $qualifiedName

        $identityRows = Get-DataTable -Connection $connection -Query @"
SELECT
    c.name AS column_name,
    ty.name AS data_type,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), ic.seed_value)) AS seed_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), ic.increment_value)) AS increment_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), ic.last_value)) AS last_value,
    CONVERT(nvarchar(100), CONVERT(decimal(38, 0), IDENT_CURRENT($qualifiedNameLiteral))) AS ident_current
FROM sys.identity_columns AS ic
JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
WHERE ic.object_id = $objectId;
"@
        $identities = @($identityRows.Rows | ForEach-Object {
            [ordered]@{
                column = [string] $_.column_name
                dataType = [string] $_.data_type
                seed = [string] $_.seed_value
                increment = [string] $_.increment_value
                lastValue = if ($_.last_value -eq [DBNull]::Value) { $null } else { [string] $_.last_value }
                identCurrent = if ($_.ident_current -eq [DBNull]::Value) { $null } else { [string] $_.ident_current }
            }
        })
        $sourceIdentitySnapshots[[string] $objectId] = @($identities | ForEach-Object {
            ([string] $_.column + '|' + [string] $_.lastValue + '|' + [string] $_.identCurrent)
        }) -join [char] 30

        $constraintRows = Get-DataTable -Connection $connection -Query @"
SELECT name, N'FOREIGN_KEY' AS kind, CONVERT(bit, is_disabled) AS is_disabled, CONVERT(bit, is_not_trusted) AS is_not_trusted
FROM sys.foreign_keys WHERE parent_object_id = $objectId
UNION ALL
SELECT name, N'CHECK' AS kind, CONVERT(bit, is_disabled) AS is_disabled, CONVERT(bit, is_not_trusted) AS is_not_trusted
FROM sys.check_constraints WHERE parent_object_id = $objectId
ORDER BY kind, name;
"@
        $constraints = @($constraintRows.Rows | ForEach-Object {
            [ordered]@{
                name = [string] $_.name
                kind = [string] $_.kind
                disabled = [bool] $_.is_disabled
                notTrusted = [bool] $_.is_not_trusted
            }
        })

        $triggerRows = Get-DataTable -Connection $connection -Query @"
SELECT name, CONVERT(bit, is_disabled) AS is_disabled
FROM sys.triggers
WHERE parent_class = 1 AND parent_id = $objectId AND is_ms_shipped = 0
ORDER BY name;
"@
        $triggers = @($triggerRows.Rows | ForEach-Object {
            [ordered]@{
                name = [string] $_.name
                disabled = [bool] $_.is_disabled
            }
        })

        $specialColumnRows = Get-DataTable -Connection $connection -Query @"
SELECT c.name,
       CONVERT(bit, c.is_computed) AS is_computed,
       CONVERT(bit, CASE WHEN ty.name IN (N'rowversion', N'timestamp') THEN 1 ELSE 0 END) AS is_rowversion
FROM sys.columns AS c
JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
WHERE c.object_id = $objectId
  AND (c.is_computed = 1 OR ty.name IN (N'rowversion', N'timestamp'))
ORDER BY c.column_id;
"@
        $computedColumns = @($specialColumnRows.Rows | Where-Object { [bool] $_.is_computed } | ForEach-Object { [string] $_.name })
        $rowversionColumns = @($specialColumnRows.Rows | Where-Object { [bool] $_.is_rowversion } | ForEach-Object { [string] $_.name })

        $formatArguments = @($bcpTableName, 'format', 'nul', '-N', '-x', '-f', $formatPath) + $bcpCommonArguments
        Invoke-BcpCommand -Executable $bcpExecutable -Arguments $formatArguments -LogPath $formatLogPath -Activity "Creating Unicode-native XML format for $qualifiedName"
        Repair-BcpXmlFormat -Path $formatPath -Columns $columns

        $exportArguments = @($bcpTableName, 'out', $dataPath, '-f', $formatPath, '-m', '1', '-e', $errorPath) + $bcpCommonArguments
        Invoke-BcpCommand -Executable $bcpExecutable -Arguments $exportArguments -LogPath $exportLogPath -Activity "Exporting $qualifiedName"
        if ((Test-Path -LiteralPath $errorPath -PathType Leaf) -and (Get-Item -LiteralPath $errorPath).Length -gt 0) {
            throw "bcp reported one or more rejected rows while exporting $qualifiedName. See '$errorPath'."
        }

        $rowCountAfter = [string] $connection.ExecuteScalar("SELECT COUNT_BIG(*) FROM $qualifiedName;")
        if ($rowCountBefore -ne $rowCountAfter) {
            throw "Row count changed while exporting $qualifiedName ($rowCountBefore before, $rowCountAfter after). Retry during a write freeze or from a consistent copy."
        }

        $modifyDateAfter = [string] $connection.ExecuteScalar("SELECT CONVERT(nvarchar(33), modify_date, 126) FROM sys.tables WHERE object_id = $objectId;")
        if ($modifyDateAfter -ne [string] $tableRow.modify_date) {
            throw "Schema metadata changed while exporting $qualifiedName. Retry after changes stop."
        }

        $tableManifest.Add([ordered]@{
            ordinal = $ordinal
            schema = $schemaName
            name = $tableName
            objectId = $objectId
            sourceModifyDate = [string] $tableRow.modify_date
            rowCount = $rowCountBefore
            columns = $columns
            hasIdentity = $identities.Count -gt 0
            identities = $identities
            computedColumns = $computedColumns
            rowversionColumns = $rowversionColumns
            constraints = $constraints
            triggers = $triggers
            data = Get-FileRecord -PackageRoot $packageRoot -RelativePath $dataRelative
            format = Get-FileRecord -PackageRoot $packageRoot -RelativePath $formatRelative
        })
    }

    # Identity generators can advance on failed/rolled-back inserts without a row
    # count change, so compare their state again after every table export.
    foreach ($tableRow in $tableRows.Rows) {
        $identityObjectId = [int] $tableRow.object_id
        $identityQualifiedName = (Quote-SqlIdentifier ([string] $tableRow.schema_name)) + '.' + (Quote-SqlIdentifier ([string] $tableRow.table_name))
        $identityQualifiedLiteral = ConvertTo-SqlStringLiteral $identityQualifiedName
        $identityStateRows = Get-DataTable -Connection $connection -Query @"
SELECT c.name AS column_name,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), ic.last_value)) AS last_value,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), IDENT_CURRENT($identityQualifiedLiteral))) AS ident_current
FROM sys.identity_columns AS ic
JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
WHERE ic.object_id = $identityObjectId;
"@
        $identityState = @($identityStateRows.Rows | ForEach-Object {
            ([string] $_.column_name + '|' + $(if ($_.last_value -eq [DBNull]::Value) { '' } else { [string] $_.last_value }) + '|' + $(if ($_.ident_current -eq [DBNull]::Value) { '' } else { [string] $_.ident_current }))
        }) -join [char] 30
        if ($sourceIdentitySnapshots[[string] $identityObjectId] -ne $identityState) {
            throw "Identity generator state changed during export for $identityQualifiedName. Retry during a write freeze or from a consistent copy."
        }
    }

    # Refresh sequence state at the end; sequence values can be allocated independently
    # of table writes. A quiet application window is still required for cross-object consistency.
    if (-not [string]::IsNullOrWhiteSpace($sequenceStateQuery)) {
        $sequenceRows = Get-DataTable -Connection $connection -Query $sequenceStateQuery
        $sequenceStates = @($sequenceRows.Rows | ForEach-Object {
            [ordered]@{
                schema = [string] $_.schema_name
                name = [string] $_.sequence_name
                startValue = [string] $_.start_value
                currentValue = [string] $_.current_value
                increment = [string] $_.increment_value
                minimumValue = [string] $_.minimum_value
                maximumValue = [string] $_.maximum_value
                dataType = [string] $_.data_type
                dataTypeSchema = [string] $_.data_type_schema
                precision = [string] $_.precision_value
                scale = [string] $_.scale_value
                cacheSize = if ($_.cache_size -eq [DBNull]::Value) { $null } else { [string] $_.cache_size }
                cached = [bool] $_.is_cached
                lastUsedValue = if ($_.last_used_value -eq [DBNull]::Value) { $null } else { [string] $_.last_used_value }
                lastUsedMetadataAvailable = [bool] $lastUsedMetadataAvailable
                ambiguousStateAcknowledged = [bool] $AcknowledgeAmbiguousSequenceState
                cycling = [bool] $_.is_cycling
                exhausted = [bool] $_.is_exhausted
            }
        })
        foreach ($sequence in $sequenceStates) {
            $snapshotKey = [string] $sequence.schema + [char] 31 + [string] $sequence.name
            $currentDefinition = [string] $sequence.startValue + '|' + [string] $sequence.increment + '|' + [string] $sequence.minimumValue + '|' + [string] $sequence.maximumValue + '|' + [string] $sequence.cycling + '|' + [string] $sequence.dataTypeSchema + '.' + [string] $sequence.dataType + '|' + [string] $sequence.precision + '|' + [string] $sequence.scale + '|' + [string] $sequence.cached + '|' + [string] $sequence.cacheSize
            if (-not $sequenceDefinitionSnapshot.ContainsKey($snapshotKey) -or $sequenceDefinitionSnapshot[$snapshotKey] -ne $currentDefinition) {
                throw "Sequence definition changed during export: $($sequence.schema).$($sequence.name). Retry after schema changes stop."
            }
            if ([bool] $sequence.exhausted) {
                throw "Sequence became exhausted during export: $($sequence.schema).$($sequence.name). Retry after establishing a dedicated sequence-state plan."
            }
        }
    }

    $manifest = [ordered]@{
        packageVersion = 1
        createdUtc = [DateTime]::UtcNow.ToString('o')
        source = $sourceFacts
        tooling = [ordered]@{
            bcpPath = $bcpExecutable
            bcpVersion = $bcpVersion
            smoRuntime = [string] $smoRuntime.source
            smoVersion = [string] $smoRuntime.version
            targetSqlServerVersionRequested = if ([string]::IsNullOrWhiteSpace($TargetSqlServerVersion)) { $null } else { $TargetSqlServerVersion }
        }
        scope = if ($TablesOnly) { 'tables-only' } else { 'logical-schema-and-programmability' }
        dataFormat = 'bcp Unicode-native (-N) with XML format files'
        filesAreEncrypted = $false
        consistency = 'Each table row count and schema modify date was stable during its own export. This is not a transactionally consistent database-wide snapshot.'
        schema = Get-FileRecord -PackageRoot $packageRoot -RelativePath 'schema.sql'
        sequences = $sequenceStates
        warnings = @($warnings)
        intentionalOmissions = @(
            'Database creation and physical file/filegroup layout',
            'Logins, users, roles, grants, and ownership mappings',
            'Database credentials, external data sources, and server-level objects',
            'Encryption keys and certificates',
            'SQL Agent jobs, linked servers, replication, CDC configuration, and operational settings'
        )
        packageSupportFiles = [ordered]@{
            importer = Get-FileRecord -PackageRoot $packageRoot -RelativePath 'scripts/Import-BcpPackage.ps1'
            readme = Get-FileRecord -PackageRoot $packageRoot -RelativePath 'README.md'
        }
        tables = $tableManifest.ToArray()
    }

    $manifestJson = $manifest | ConvertTo-Json -Depth 12
    Write-Utf8File -Path (Join-Path $packageRoot 'manifest.json') -Content ($manifestJson + "`r`n") -Bom $false
    Remove-Item -LiteralPath $incompleteMarker

    Write-Host ''
    Write-Host "Export complete: $packageRoot"
    Write-Host "Tables exported: $($tableManifest.Count)"
    Write-Warning 'The package is not encrypted; handle it according to the sensitivity of the exported content.'
    Write-Warning 'BCP is SQL Server-specific; the receiving team should import into an empty SQL Server staging database before transforming data for a downstream system.'
}
finally {
    $bcpPassword = $null
    $bcpAuthArguments = $null
    $bcpCommonArguments = $null
    $formatArguments = $null
    $exportArguments = $null
    if ($null -ne $connection) {
        try { $connection.Disconnect() } catch { }
    }
}
