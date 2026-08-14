#requires -Version 5.1

<#
.SYNOPSIS
Imports and validates a SQL Server BCP transfer package.

.DESCRIPTION
Validates the package manifest and file hashes, applies the packaged schema to
a new empty database, loads every table with BCP, restores supported identity,
sequence, constraint, and trigger state, and writes an import report.

.EXAMPLE
.\Import-BcpPackage.ps1 -TargetServerInstance 'SQL02' -TargetDatabase 'LegacyApp_Staging'

.EXAMPLE
$credential = Get-Credential
.\Import-BcpPackage.ps1 -TargetServerInstance 'SQL02' -TargetDatabase 'LegacyApp_Staging' -Authentication Sql -Credential $credential

.NOTES
Run the packaged copy from its scripts directory. The target database must
already exist, be empty, and have an appropriate collation and compatibility
level.
#>

[CmdletBinding()]
param(
    [string] $PackageDirectory,

    [Parameter(Mandatory = $true)]
    [string] $TargetServerInstance,

    [Parameter(Mandatory = $true)]
    [string] $TargetDatabase,

    [ValidateSet('Windows', 'Sql')]
    [string] $Authentication = 'Windows',

    [PSCredential] $Credential,

    [switch] $TrustServerCertificate,

    [switch] $AcknowledgeBcpTransportSecurity,

    [string] $BcpPath = 'bcp.exe',

    [string[]] $AdditionalBcpArguments = @(),

    [ValidateRange(1, 1000000)]
    [int] $BatchSize = 10000,

    [switch] $SchemaAlreadyApplied,

    [switch] $AllowModifiedSchema,

    [string] $LogDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Initialize-SmoRuntime {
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
assemblies were discovered. Run this importer from a machine with an approved
SqlServer module or SQL Server Management Studio installation.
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
    $connection.ApplicationName = 'SQL Server BCP Transfer Import'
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

function Resolve-PackagePath {
    param(
        [Parameter(Mandatory = $true)][string] $Root,
        [Parameter(Mandatory = $true)][string] $RelativePath
    )

    if ([IO.Path]::IsPathRooted($RelativePath)) {
        throw "Manifest path must be relative: '$RelativePath'."
    }
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    $nativeRelative = $RelativePath.Replace('/', [IO.Path]::DirectorySeparatorChar)
    $candidate = [IO.Path]::GetFullPath((Join-Path $rootFull $nativeRelative))
    if (-not $candidate.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Manifest path escapes the package directory: '$RelativePath'."
    }
    return $candidate
}

function Assert-FileRecord {
    param(
        [Parameter(Mandatory = $true)][string] $Root,
        [Parameter(Mandatory = $true)] $Record,
        [Parameter(Mandatory = $true)][string] $Description,
        [switch] $SkipHash
    )

    $path = Resolve-PackagePath -Root $Root -RelativePath ([string] $Record.path)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "$Description is missing: '$path'."
    }
    $file = Get-Item -LiteralPath $path
    if (-not $SkipHash) {
        $expectedLength = [Int64]::Parse([string] $Record.bytes, [Globalization.CultureInfo]::InvariantCulture)
        if ($file.Length -ne $expectedLength) {
            throw "$Description length mismatch for '$path' (expected $expectedLength, found $($file.Length))."
        }
        $actualHash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne ([string] $Record.sha256).ToLowerInvariant()) {
            throw "$Description SHA-256 mismatch for '$path'."
        }
    }
    return $path
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string] $Content
    )
    $encoding = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($Path, $Content, $encoding)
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

function Invoke-SchemaFile {
    param(
        [Parameter(Mandatory = $true)][string] $Instance,
        [Parameter(Mandatory = $true)][string] $DatabaseName,
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $AuthMode,
        [PSCredential] $SqlCredential,
        [bool] $TrustCertificate,
        [bool] $RequireClientEncryption
    )

    $command = Get-Command Invoke-Sqlcmd -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $parameters = @{
            ServerInstance = $Instance
            Database = $DatabaseName
            InputFile = $Path
            AbortOnError = $true
            OutputSqlErrors = $true
            ErrorAction = 'Stop'
        }
        if ($command.Parameters.ContainsKey('DisableVariables')) {
            $parameters.DisableVariables = $true
        }
        if ($command.Parameters.ContainsKey('DisableCommands')) {
            $parameters.DisableCommands = $true
        }
        if ($command.Parameters.ContainsKey('EncryptConnection')) {
            $parameters.EncryptConnection = $true
        }
        if ($TrustCertificate -and $command.Parameters.ContainsKey('TrustServerCertificate')) {
            $parameters.TrustServerCertificate = $true
        }
        if ($AuthMode -eq 'Sql') {
            $parameters.Credential = $SqlCredential
        }
        Invoke-Sqlcmd @parameters | Out-Host
        return
    }

    # SSMS installs sqlcmd alongside bcp. Use it when the PowerShell command is
    # unavailable; SQLCMDPASSWORD keeps the password out of the argument list.
    $sqlcmd = Get-Command sqlcmd.exe -ErrorAction Stop
    $arguments = @('-S', $Instance, '-d', $DatabaseName, '-b', '-V', '16', '-r', '1', '-x', '-i', $Path)
    if ($RequireClientEncryption) {
        $arguments += '-N'
    }
    if ($TrustCertificate) {
        $arguments += '-C'
    }
    if ($AuthMode -eq 'Windows') {
        $arguments += '-E'
    }
    else {
        $arguments += @('-U', $SqlCredential.UserName)
    }

    $hadSqlCmdPassword = Test-Path Env:SQLCMDPASSWORD
    $previousSqlCmdPassword = $env:SQLCMDPASSWORD
    try {
        if ($AuthMode -eq 'Sql') {
            $env:SQLCMDPASSWORD = ConvertTo-PlainText $SqlCredential.Password
        }
        $output = @(& $sqlcmd.Source @arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
        $output | ForEach-Object { Write-Host $_ }
        if ($exitCode -ne 0) {
            throw "Applying schema.sql failed with sqlcmd exit code $exitCode."
        }
    }
    finally {
        if ($hadSqlCmdPassword) {
            $env:SQLCMDPASSWORD = $previousSqlCmdPassword
        }
        else {
            Remove-Item Env:SQLCMDPASSWORD -ErrorAction SilentlyContinue
        }
        $previousSqlCmdPassword = $null
        $arguments = $null
    }
}

if ($Authentication -eq 'Sql' -and $null -eq $Credential) {
    throw '-Credential is required when -Authentication Sql is used.'
}

$smoRuntime = Initialize-SmoRuntime
Write-Host "SMO runtime: $($smoRuntime.source) (version $($smoRuntime.version))."
Add-Type -AssemblyName System.Numerics

if ([string]::IsNullOrWhiteSpace($PackageDirectory)) {
    $PackageDirectory = Split-Path -Parent $PSScriptRoot
}
$packageRoot = [IO.Path]::GetFullPath($PackageDirectory)
$manifestPath = Join-Path $packageRoot 'manifest.json'
if (Test-Path -LiteralPath (Join-Path $packageRoot 'EXPORT-INCOMPLETE.txt')) {
    throw 'The package still contains EXPORT-INCOMPLETE.txt and must not be imported.'
}
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "manifest.json was not found in '$packageRoot'."
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ([int] $manifest.packageVersion -ne 1) {
    throw "Unsupported package version '$($manifest.packageVersion)'."
}
if ([bool] $manifest.filesAreEncrypted) {
    throw 'This importer cannot process encrypted payload files. Decrypt the outer package into the original manifest-defined plaintext layout before importing.'
}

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
    $automaticBcpSecurityArguments += '-Ym'
    if ($TrustServerCertificate) {
        $automaticBcpSecurityArguments += '-u'
    }
}
elseif (-not $AcknowledgeBcpTransportSecurity) {
    throw @"
This bcp version does not expose the BCP 18 client TLS switches. Confirm that the
target SQL Server forces encrypted connections (or use an organization-approved
encrypted connection configuration), then rerun with
-AcknowledgeBcpTransportSecurity. -TrustServerCertificate affects SMO and
Invoke-Sqlcmd only on this older BCP version.
"@
}
else {
    Write-Warning 'BCP transport security is controlled outside this script for BCP versions before 18; that configuration was explicitly acknowledged.'
}
if ($null -ne $manifest.tooling -and -not [string]::IsNullOrWhiteSpace([string] $manifest.tooling.bcpVersion) -and
    [string] $manifest.tooling.bcpVersion -ne $bcpVersion) {
    Write-Warning "Import bcp version differs from the exporter. Exporter: '$($manifest.tooling.bcpVersion)'. Importer: '$bcpVersion'. Use the same or newer compatible utility and test the staging import."
}

# Validate every payload before making any target changes.
foreach ($requiredProperty in @('source', 'schema', 'sequences', 'tables', 'packageSupportFiles')) {
    if ($null -eq $manifest.PSObject.Properties[$requiredProperty]) {
        throw "Manifest package version 1 is missing required property '$requiredProperty'. Obtain a complete package generated by the matching exporter."
    }
}
$schemaPath = Assert-FileRecord -Root $packageRoot -Record $manifest.schema -Description 'Schema file' -SkipHash:$AllowModifiedSchema
if ($AllowModifiedSchema) {
    Write-Warning 'schema.sql hash validation was explicitly bypassed. Data and format-file hashes are still enforced.'
}
$tables = @($manifest.tables)
$identityStatePlan = @{}
$sequenceStatePlan = @{}
foreach ($table in $tables) {
    if ([string] $table.rowCount -notmatch '^\d+$') {
        throw "Invalid row count in manifest for $($table.schema).$($table.name)."
    }
    foreach ($identity in @($table.identities)) {
        foreach ($identityValueName in @('seed', 'increment')) {
            if ([string] $identity.$identityValueName -notmatch '^[+-]?\d+$') {
                throw "Invalid identity $identityValueName in manifest for $($table.schema).$($table.name)."
            }
        }
        foreach ($optionalIdentityValueName in @('lastValue', 'identCurrent')) {
            if ($null -ne $identity.$optionalIdentityValueName -and
                -not [string]::IsNullOrWhiteSpace([string] $identity.$optionalIdentityValueName) -and
                [string] $identity.$optionalIdentityValueName -notmatch '^[+-]?\d+$') {
                throw "Invalid identity $optionalIdentityValueName in manifest for $($table.schema).$($table.name)."
            }
        }
    }
}
foreach ($sequence in @($manifest.sequences)) {
    foreach ($sequenceValueName in @('startValue', 'currentValue', 'increment', 'minimumValue', 'maximumValue')) {
        if ([string] $sequence.$sequenceValueName -notmatch '^[+-]?\d+$') {
            throw "Invalid sequence $sequenceValueName in manifest for $($sequence.schema).$($sequence.name)."
        }
    }
    if ([bool] $sequence.exhausted) {
        throw "Cannot generically preserve exhausted sequence $($sequence.schema).$($sequence.name)."
    }
}
$resolvedFiles = @{}
foreach ($table in $tables) {
    $key = [string] $table.ordinal
    $resolvedFiles["data-$key"] = Assert-FileRecord -Root $packageRoot -Record $table.data -Description "Data file for $($table.schema).$($table.name)"
    $resolvedFiles["format-$key"] = Assert-FileRecord -Root $packageRoot -Record $table.format -Description "Format file for $($table.schema).$($table.name)"
    foreach ($path in @([string] $resolvedFiles["data-$key"], [string] $resolvedFiles["format-$key"])) {
        if ($path.Length -gt 250) {
            throw "The relocated package path is too long for reliable bcp use: '$path'. Extract the package to a shorter directory."
        }
    }
}
if ($null -ne $manifest.packageSupportFiles) {
    $null = Assert-FileRecord -Root $packageRoot -Record $manifest.packageSupportFiles.importer -Description 'Packaged importer'
    $null = Assert-FileRecord -Root $packageRoot -Record $manifest.packageSupportFiles.readme -Description 'Package README'
}

if ([string]::IsNullOrWhiteSpace($LogDirectory)) {
    $LogDirectory = Join-Path $packageRoot ("logs\import-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$logRoot = [IO.Path]::GetFullPath($LogDirectory)
$prospectiveImportIndex = 0
foreach ($table in $tables) {
    $prospectiveImportIndex++
    foreach ($prospectivePath in @(
        (Join-Path $logRoot ("{0:D5}-import.log" -f $prospectiveImportIndex)),
        (Join-Path $logRoot ("{0:D5}-errors.bcp" -f $prospectiveImportIndex))
    )) {
        if ($prospectivePath.Length -gt 250) {
            throw "The import log/error path is too long for reliable bcp use: '$prospectivePath'. Choose a shorter -LogDirectory."
        }
    }
}
if (Test-Path -LiteralPath $logRoot) {
    if (@(Get-ChildItem -LiteralPath $logRoot -Force).Count -gt 0) {
        throw "Import log directory '$logRoot' is not empty. Choose a new directory so logs and error files cannot be confused with an earlier run."
    }
}
else {
    [IO.Directory]::CreateDirectory($logRoot) | Out-Null
}

$incompleteMarker = Join-Path $logRoot 'IMPORT-INCOMPLETE.txt'
Write-Utf8File -Path $incompleteMarker -Content "This import did not complete. Inspect import-report.json and the per-table logs before retrying.`r`n"
$reportPath = Join-Path $logRoot 'import-report.json'
$tableReports = New-Object 'Collections.Generic.List[object]'
$report = [ordered]@{
    startedUtc = [DateTime]::UtcNow.ToString('o')
    completedUtc = $null
    status = 'running'
    targetServerInstance = $TargetServerInstance
    targetDatabase = $TargetDatabase
    packageDirectory = $packageRoot
    schemaHashBypassed = [bool] $AllowModifiedSchema
    schemaAlreadyApplied = [bool] $SchemaAlreadyApplied
    error = $null
    tables = $tableReports
}

$connection = $null
$bcpPassword = $null
$bcpAuthArguments = $null
$bcpCommonArguments = $null
$arguments = $null
try {
    $connection = New-SmoServerConnection -Instance $TargetServerInstance -DatabaseName $TargetDatabase -AuthMode $Authentication -SqlCredential $Credential -TrustCertificate ([bool] $TrustServerCertificate)
    $server = New-Object Microsoft.SqlServer.Management.Smo.Server($connection)
    $databaseObject = $server.Databases[$TargetDatabase]
    if ($null -eq $databaseObject) {
        throw "Target database '$TargetDatabase' does not exist or is not accessible on '$TargetServerInstance'. Create an empty database first."
    }

    $targetProductVersion = [string] $connection.ExecuteScalar("SELECT CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion'));")
    Write-Host "Target: SQL Server $targetProductVersion; database '$TargetDatabase'."
    if ([string] $databaseObject.Collation -ne [string] $manifest.source.collation) {
        Write-Warning "Target collation '$($databaseObject.Collation)' differs from source '$($manifest.source.collation)'. Confirm this is intentional."
    }
    if ([string] $databaseObject.CompatibilityLevel -ne [string] $manifest.source.compatibilityLevel) {
        Write-Warning "Target compatibility '$($databaseObject.CompatibilityLevel)' differs from source '$($manifest.source.compatibilityLevel)'. Confirm this is intentional."
    }

    $existingUserTableCount = [int] $connection.ExecuteScalar('SELECT COUNT(*) FROM sys.tables WHERE is_ms_shipped = 0;')
    if (-not $SchemaAlreadyApplied) {
        if ($existingUserTableCount -ne 0) {
            throw "Target database already has $existingUserTableCount user table(s). Use a new empty database, or use -SchemaAlreadyApplied only after deliberately applying and reviewing schema.sql."
        }
        Write-Host 'Applying schema.sql to the empty target database...'
        Invoke-SchemaFile -Instance $TargetServerInstance -DatabaseName $TargetDatabase -Path $schemaPath -AuthMode $Authentication -SqlCredential $Credential -TrustCertificate ([bool] $TrustServerCertificate) -RequireClientEncryption ($bcpMajorVersion -ge 18)
    }
    else {
        $manifestTableCount = $tables.Count
        if ($existingUserTableCount -ne $manifestTableCount) {
            throw "-SchemaAlreadyApplied requires the target to contain exactly the $manifestTableCount manifest table(s); it currently has $existingUserTableCount. Use a dedicated empty staging database."
        }
    }

    # Every manifest table must now exist, be empty, and have the same BCP-facing
    # column contract. Reviewed schema edits may alter non-data objects, but a
    # changed column contract needs a deliberate ETL rather than this importer.
    foreach ($table in $tables) {
        $schemaName = [string] $table.schema
        $tableName = [string] $table.name
        $qualifiedName = (Quote-SqlIdentifier $schemaName) + '.' + (Quote-SqlIdentifier $tableName)
        $bcpTableName = $schemaName + '.' + $tableName
        $objectLiteral = ConvertTo-SqlStringLiteral $qualifiedName
        $exists = [int] $connection.ExecuteScalar("SELECT CASE WHEN OBJECT_ID($objectLiteral, N'U') IS NULL THEN 0 ELSE 1 END;")
        if ($exists -ne 1) {
            throw "Target table $qualifiedName does not exist after schema preparation."
        }
        $currentCount = [string] $connection.ExecuteScalar("SELECT COUNT_BIG(*) FROM $qualifiedName;")
        if ($currentCount -ne '0') {
            throw "Target table $qualifiedName is not empty ($currentCount rows). Import only into a new/empty staging schema."
        }

        $targetColumnTable = $connection.ExecuteWithResults(@"
SELECT
    ROW_NUMBER() OVER (ORDER BY c.column_id) AS ordinal,
    c.name,
    SCHEMA_NAME(ty.schema_id) AS typeSchema,
    ty.name AS typeName,
    CONVERT(nvarchar(20), c.max_length) AS max_length,
    CONVERT(nvarchar(20), c.precision) AS column_precision,
    CONVERT(nvarchar(20), c.scale) AS column_scale,
    c.collation_name AS collation,
    CONVERT(bit, c.is_nullable) AS nullable,
    CONVERT(bit, c.is_identity) AS [identity],
    CONVERT(bit, c.is_computed) AS computed,
    CONVERT(bit, c.is_sparse) AS sparse,
    CONVERT(bit, c.is_column_set) AS columnSet,
    CONVERT(bit, c.is_ansi_padded) AS ansiPadded,
    CONVERT(bit, c.is_rowguidcol) AS [rowGuidCol],
    CONVERT(bit, CASE WHEN cc.is_persisted = 1 THEN 1 ELSE 0 END) AS [persisted]
FROM sys.columns AS c
JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
LEFT JOIN sys.computed_columns AS cc ON cc.object_id = c.object_id AND cc.column_id = c.column_id
WHERE c.object_id = OBJECT_ID($objectLiteral, N'U')
ORDER BY c.column_id;
"@).Tables[0]
        $expectedColumns = @($table.columns)
        if ($targetColumnTable.Rows.Count -ne $expectedColumns.Count) {
            throw "Target column contract differs from the source manifest for $qualifiedName. Keep data columns identical or use a deliberate transformation process."
        }
        for ($columnIndex = 0; $columnIndex -lt $expectedColumns.Count; $columnIndex++) {
            $actualColumn = $targetColumnTable.Rows[$columnIndex]
            $expectedColumn = $expectedColumns[$columnIndex]
            $actualCollation = if ($actualColumn.collation -eq [DBNull]::Value) { $null } else { [string] $actualColumn.collation }
            $expectedCollation = if ($null -eq $expectedColumn.collation) { $null } else { [string] $expectedColumn.collation }
            $columnMatches =
                ([int] $actualColumn.ordinal -eq [int] $expectedColumn.ordinal) -and
                ([string] $actualColumn.name -ceq [string] $expectedColumn.name) -and
                ([string] $actualColumn.typeSchema -ceq [string] $expectedColumn.typeSchema) -and
                ([string] $actualColumn.typeName -ceq [string] $expectedColumn.typeName) -and
                ([string] $actualColumn.max_length -eq [string] $expectedColumn.maxLength) -and
                ([string] $actualColumn.column_precision -eq [string] $expectedColumn.precision) -and
                ([string] $actualColumn.column_scale -eq [string] $expectedColumn.scale) -and
                ($actualCollation -ceq $expectedCollation) -and
                ([bool] $actualColumn.nullable -eq [bool] $expectedColumn.nullable) -and
                ([bool] $actualColumn.identity -eq [bool] $expectedColumn.identity) -and
                ([bool] $actualColumn.computed -eq [bool] $expectedColumn.computed) -and
                ([bool] $actualColumn.sparse -eq [bool] $expectedColumn.sparse) -and
                ([bool] $actualColumn.columnSet -eq [bool] $expectedColumn.columnSet) -and
                ([bool] $actualColumn.ansiPadded -eq [bool] $expectedColumn.ansiPadded) -and
                ([bool] $actualColumn.rowGuidCol -eq [bool] $expectedColumn.rowGuidCol) -and
                ([bool] $actualColumn.persisted -eq [bool] $expectedColumn.persisted)
            if (-not $columnMatches) {
                throw "Target column contract differs from the source manifest for $qualifiedName at column ordinal $($expectedColumn.ordinal) ('$($expectedColumn.name)'). Keep data columns identical or use a deliberate transformation process."
            }
        }

        $targetIdentityRows = @($connection.ExecuteWithResults(@"
SELECT c.name AS [column], ty.name AS dataType,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), ic.seed_value)) AS seed,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), ic.increment_value)) AS increment,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), ic.last_value)) AS last_value,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), IDENT_CURRENT($objectLiteral))) AS ident_current
FROM sys.identity_columns AS ic
JOIN sys.columns AS c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id
WHERE ic.object_id = OBJECT_ID($objectLiteral, N'U');
"@).Tables[0].Rows)
        $expectedIdentities = @($table.identities)
        if ($targetIdentityRows.Count -ne $expectedIdentities.Count) {
            throw "Target identity definition differs from the source manifest for $qualifiedName."
        }
        for ($identityIndex = 0; $identityIndex -lt $expectedIdentities.Count; $identityIndex++) {
            $actual = $targetIdentityRows[$identityIndex]
            $expected = $expectedIdentities[$identityIndex]
            if ([string] $actual.column -ne [string] $expected.column -or
                [string] $actual.dataType -ne [string] $expected.dataType -or
                [string] $actual.seed -ne [string] $expected.seed -or
                [string] $actual.increment -ne [string] $expected.increment) {
                throw "Target identity definition differs from the source manifest for $qualifiedName."
            }
            $targetIdentityFresh = ($actual.last_value -eq [DBNull]::Value) -and
                (($actual.ident_current -eq [DBNull]::Value) -or ([string] $actual.ident_current -eq [string] $expected.seed))
            if (-not $targetIdentityFresh) {
                throw "Target identity state for $qualifiedName is not fresh. -SchemaAlreadyApplied requires newly-created or TRUNCATE-reset empty tables, not DELETE-emptied/reseeded tables."
            }
        }
    }

    # Validate sequence existence and its immutable behavioral contract before
    # any table load commits. Only current/next state is changed later.
    foreach ($sequence in @($manifest.sequences)) {
        $sequenceQualified = (Quote-SqlIdentifier ([string] $sequence.schema)) + '.' + (Quote-SqlIdentifier ([string] $sequence.name))
        $sequenceLiteral = ConvertTo-SqlStringLiteral $sequenceQualified
        $sequenceCheck = $connection.ExecuteWithResults(@"
SELECT CONVERT(nvarchar(100), CONVERT(decimal(38,0), seq.increment)) AS increment_value,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), seq.minimum_value)) AS minimum_value,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), seq.maximum_value)) AS maximum_value,
       CONVERT(nvarchar(100), CONVERT(decimal(38,0), seq.start_value)) AS start_value,
       ty.name AS data_type,
       SCHEMA_NAME(ty.schema_id) AS data_type_schema,
       CONVERT(nvarchar(20), seq.precision) AS precision_value,
       CONVERT(nvarchar(20), seq.scale) AS scale_value,
       CONVERT(nvarchar(100), seq.cache_size) AS cache_size,
       CONVERT(bit, seq.is_cached) AS is_cached,
       CONVERT(bit, seq.is_cycling) AS is_cycling
FROM sys.sequences AS seq
JOIN sys.types AS ty ON ty.user_type_id = seq.user_type_id
WHERE seq.object_id = OBJECT_ID($sequenceLiteral, N'SO');
"@).Tables[0]
        if ($sequenceCheck.Rows.Count -ne 1) {
            throw "Target sequence $sequenceQualified is missing."
        }
        $sequenceRow = $sequenceCheck.Rows[0]
        $actualCacheSize = if ($sequenceRow.cache_size -eq [DBNull]::Value) { $null } else { [string] $sequenceRow.cache_size }
        $expectedCacheSize = if ($null -eq $sequence.cacheSize) { $null } else { [string] $sequence.cacheSize }
        if ([string] $sequenceRow.increment_value -ne [string] $sequence.increment -or
            [string] $sequenceRow.start_value -ne [string] $sequence.startValue -or
            [string] $sequenceRow.minimum_value -ne [string] $sequence.minimumValue -or
            [string] $sequenceRow.maximum_value -ne [string] $sequence.maximumValue -or
            [string] $sequenceRow.data_type -ne [string] $sequence.dataType -or
            [string] $sequenceRow.data_type_schema -ne [string] $sequence.dataTypeSchema -or
            [string] $sequenceRow.precision_value -ne [string] $sequence.precision -or
            [string] $sequenceRow.scale_value -ne [string] $sequence.scale -or
            [bool] $sequenceRow.is_cached -ne [bool] $sequence.cached -or
            $actualCacheSize -ne $expectedCacheSize -or
            [bool] $sequenceRow.is_cycling -ne [bool] $sequence.cycling) {
            throw "Target sequence definition differs from the source manifest for $sequenceQualified."
        }
    }

    # Snapshot the actual reviewed target integrity state. This is intentionally
    # target-derived so schema edits cannot leave added objects disabled.
    $targetConstraintRows = $connection.ExecuteWithResults(@"
SELECT s.name AS schema_name, t.name AS table_name, fk.name AS constraint_name,
       N'FOREIGN_KEY' AS kind, CONVERT(bit, fk.is_disabled) AS is_disabled,
       CONVERT(bit, fk.is_not_trusted) AS is_not_trusted
FROM sys.foreign_keys AS fk
JOIN sys.tables AS t ON t.object_id = fk.parent_object_id
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0
UNION ALL
SELECT s.name, t.name, cc.name, N'CHECK', CONVERT(bit, cc.is_disabled),
       CONVERT(bit, cc.is_not_trusted)
FROM sys.check_constraints AS cc
JOIN sys.tables AS t ON t.object_id = cc.parent_object_id
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE t.is_ms_shipped = 0
ORDER BY schema_name, table_name, kind, constraint_name;
"@).Tables[0]
    $targetConstraintStates = @($targetConstraintRows.Rows | ForEach-Object {
        [ordered]@{
            schema = [string] $_.schema_name
            table = [string] $_.table_name
            name = [string] $_.constraint_name
            kind = [string] $_.kind
            disabled = [bool] $_.is_disabled
            notTrusted = [bool] $_.is_not_trusted
        }
    })
    $targetTriggerRows = $connection.ExecuteWithResults(@"
SELECT s.name AS schema_name, t.name AS table_name, tr.name AS trigger_name,
       CONVERT(bit, tr.is_disabled) AS is_disabled
FROM sys.triggers AS tr
JOIN sys.tables AS t ON t.object_id = tr.parent_id
JOIN sys.schemas AS s ON s.schema_id = t.schema_id
WHERE tr.parent_class = 1 AND tr.is_ms_shipped = 0
ORDER BY s.name, t.name, tr.name;
"@).Tables[0]
    $targetTriggerStates = @($targetTriggerRows.Rows | ForEach-Object {
        [ordered]@{
            schema = [string] $_.schema_name
            table = [string] $_.table_name
            name = [string] $_.trigger_name
            disabled = [bool] $_.is_disabled
        }
    })

    foreach ($constraint in $targetConstraintStates) {
        $qualifiedName = (Quote-SqlIdentifier ([string] $constraint.schema)) + '.' + (Quote-SqlIdentifier ([string] $constraint.table))
        $constraintName = Quote-SqlIdentifier ([string] $constraint.name)
        $connection.ExecuteNonQuery("ALTER TABLE $qualifiedName NOCHECK CONSTRAINT $constraintName;") | Out-Null
    }
    foreach ($trigger in $targetTriggerStates) {
        $qualifiedName = (Quote-SqlIdentifier ([string] $trigger.schema)) + '.' + (Quote-SqlIdentifier ([string] $trigger.table))
        $triggerName = Quote-SqlIdentifier ([string] $trigger.name)
        $connection.ExecuteNonQuery("DISABLE TRIGGER $triggerName ON $qualifiedName;") | Out-Null
    }

    if ($Authentication -eq 'Sql') {
        $bcpPassword = ConvertTo-PlainText $Credential.Password
        $bcpAuthArguments = @('-U', $Credential.UserName, '-P', $bcpPassword)
    }
    else {
        $bcpAuthArguments = @('-T')
    }
    $bcpCommonArguments = @('-S', $TargetServerInstance, '-d', $TargetDatabase, '-q') + $automaticBcpSecurityArguments + $AdditionalBcpArguments + $bcpAuthArguments

    $index = 0
    foreach ($table in $tables) {
        $index++
        $schemaName = [string] $table.schema
        $tableName = [string] $table.name
        $qualifiedName = (Quote-SqlIdentifier $schemaName) + '.' + (Quote-SqlIdentifier $tableName)
        $bcpTableName = $schemaName + '.' + $tableName
        $key = [string] $table.ordinal
        $dataPath = [string] $resolvedFiles["data-$key"]
        $formatPath = [string] $resolvedFiles["format-$key"]
        $logPath = Join-Path $logRoot ("{0:D5}-import.log" -f $index)
        $errorPath = Join-Path $logRoot ("{0:D5}-errors.bcp" -f $index)

        $arguments = @(
            $bcpTableName,
            'in',
            $dataPath,
            '-f', $formatPath,
            '-k',
            '-m', '1',
            '-b', [string] $BatchSize,
            '-h', 'TABLOCK',
            '-e', $errorPath
        )
        if ([bool] $table.hasIdentity) {
            $arguments += '-E'
        }
        $arguments += $bcpCommonArguments

        Write-Host ''
        Invoke-BcpCommand -Executable $bcpExecutable -Arguments $arguments -LogPath $logPath -Activity "[$index/$($tables.Count)] Importing $qualifiedName"
        if ((Test-Path -LiteralPath $errorPath -PathType Leaf) -and (Get-Item -LiteralPath $errorPath).Length -gt 0) {
            throw "bcp rejected one or more rows while importing $qualifiedName. See '$errorPath'."
        }
        $targetCount = [string] $connection.ExecuteScalar("SELECT COUNT_BIG(*) FROM $qualifiedName;")
        $expectedCount = [string] $table.rowCount
        if ($targetCount -ne $expectedCount) {
            throw "Row-count mismatch for $qualifiedName (expected $expectedCount, loaded $targetCount)."
        }
        $tableReports.Add([ordered]@{
            schema = $schemaName
            name = $tableName
            expectedRows = $expectedCount
            loadedRows = $targetCount
            status = 'loaded'
            log = $logPath
        })
    }

    # Restore the source identity generator state. For a previously-used but currently
    # empty source table, a newly-created empty target uses the reseed value itself on
    # its first insert, so reseed to source last_value + increment.
    foreach ($table in $tables) {
        $identities = @($table.identities)
        if ($identities.Count -eq 0) {
            continue
        }
        $identity = $identities[0]
        $lastValueText = [string] $identity.lastValue
        $identCurrentText = [string] $identity.identCurrent
        $incrementText = [string] $identity.increment
        $seedText = [string] $identity.seed
        if ([string]::IsNullOrWhiteSpace($lastValueText)) {
            # Pristine/TRUNCATE-reset state reports IDENT_CURRENT as the seed and
            # requires no action. A distinct IDENT_CURRENT reflects a pending
            # manual reseed; on a fresh empty target, reseed to that exact value.
            if ([string]::IsNullOrWhiteSpace($identCurrentText) -or $identCurrentText -eq $seedText) {
                continue
            }
            if ($identCurrentText -notmatch '^[+-]?\d+$') {
                throw "Unsafe or unsupported identity metadata for $($table.schema).$($table.name)."
            }
            $qualifiedName = (Quote-SqlIdentifier ([string] $table.schema)) + '.' + (Quote-SqlIdentifier ([string] $table.name))
            $qualifiedLiteral = ConvertTo-SqlStringLiteral $qualifiedName
            $connection.ExecuteNonQuery("DBCC CHECKIDENT ($qualifiedLiteral, RESEED, $identCurrentText) WITH NO_INFOMSGS;") | Out-Null
            continue
        }
        if ($lastValueText -notmatch '^[+-]?\d+$' -or $incrementText -notmatch '^[+-]?\d+$') {
            throw "Unsafe or unsupported identity metadata for $($table.schema).$($table.name)."
        }
        $reseedValue = $lastValueText
        if ([string] $table.rowCount -eq '0') {
            $lastValue = [Numerics.BigInteger]::Parse($lastValueText, [Globalization.CultureInfo]::InvariantCulture)
            $increment = [Numerics.BigInteger]::Parse($incrementText, [Globalization.CultureInfo]::InvariantCulture)
            $reseedValue = ($lastValue + $increment).ToString([Globalization.CultureInfo]::InvariantCulture)
        }
        $qualifiedName = (Quote-SqlIdentifier ([string] $table.schema)) + '.' + (Quote-SqlIdentifier ([string] $table.name))
        $qualifiedLiteral = ConvertTo-SqlStringLiteral $qualifiedName
        $connection.ExecuteNonQuery("DBCC CHECKIDENT ($qualifiedLiteral, RESEED, $reseedValue) WITH NO_INFOMSGS;") | Out-Null
    }

    # SMO scripts a sequence definition, but a staging clone must also preserve the
    # next value. ALTER SEQUENCE RESTART WITH specifies the next value returned.
    foreach ($sequence in @($manifest.sequences)) {
        foreach ($valueName in @('startValue', 'currentValue', 'increment', 'minimumValue', 'maximumValue')) {
            if ([string] $sequence.$valueName -notmatch '^[+-]?\d+$') {
                throw "Unsafe or unsupported sequence metadata for $($sequence.schema).$($sequence.name)."
            }
        }
        if ([bool] $sequence.exhausted) {
            throw "Cannot generically preserve exhausted sequence $($sequence.schema).$($sequence.name)."
        }

        $start = [Numerics.BigInteger]::Parse([string] $sequence.startValue, [Globalization.CultureInfo]::InvariantCulture)
        $current = [Numerics.BigInteger]::Parse([string] $sequence.currentValue, [Globalization.CultureInfo]::InvariantCulture)
        $increment = [Numerics.BigInteger]::Parse([string] $sequence.increment, [Globalization.CultureInfo]::InvariantCulture)
        $minimum = [Numerics.BigInteger]::Parse([string] $sequence.minimumValue, [Globalization.CultureInfo]::InvariantCulture)
        $maximum = [Numerics.BigInteger]::Parse([string] $sequence.maximumValue, [Globalization.CultureInfo]::InvariantCulture)

        # sys.sequences reports START WITH as current_value before first use. SQL Server
        # 2017+ exposes last_used_value. On older versions, conservatively advance to
        # avoid reusing an allocated value; a never-used sequence may skip START WITH.
        $wasUsed = if ([bool] $sequence.lastUsedMetadataAvailable) {
            if (($null -eq $sequence.lastUsedValue) -and ($current -eq $start) -and [bool] $sequence.ambiguousStateAcknowledged) {
                # Prefer a harmless gap over reusing a value that might have been
                # allocated by sp_sequence_get_range(size=1).
                $true
            }
            else {
                ($null -ne $sequence.lastUsedValue) -or ($current -ne $start)
            }
        }
        else {
            $true
        }
        $next = if ($wasUsed) { $current + $increment } else { $start }
        if ($next -gt $maximum -or $next -lt $minimum) {
            if (-not [bool] $sequence.cycling) {
                throw "Sequence $($sequence.schema).$($sequence.name) would be exhausted at its next value."
            }
            $next = if ($increment.Sign -gt 0) { $minimum } else { $maximum }
        }

        $qualifiedSequence = (Quote-SqlIdentifier ([string] $sequence.schema)) + '.' + (Quote-SqlIdentifier ([string] $sequence.name))
        $nextText = $next.ToString([Globalization.CultureInfo]::InvariantCulture)
        $connection.ExecuteNonQuery("ALTER SEQUENCE $qualifiedSequence RESTART WITH $nextText;") | Out-Null
    }

    # Restore every target CHECK/FK constraint's pre-load enabled/trust state.
    foreach ($constraint in $targetConstraintStates) {
        $qualifiedName = (Quote-SqlIdentifier ([string] $constraint.schema)) + '.' + (Quote-SqlIdentifier ([string] $constraint.table))
        $constraintName = Quote-SqlIdentifier ([string] $constraint.name)
        if ([bool] $constraint.disabled) {
            $sql = "ALTER TABLE $qualifiedName NOCHECK CONSTRAINT $constraintName;"
        }
        elseif ([bool] $constraint.notTrusted) {
            $sql = "ALTER TABLE $qualifiedName WITH NOCHECK CHECK CONSTRAINT $constraintName;"
        }
        else {
            $sql = "ALTER TABLE $qualifiedName WITH CHECK CHECK CONSTRAINT $constraintName;"
        }
        $connection.ExecuteNonQuery($sql) | Out-Null
    }

    # Restore every target DML trigger's pre-load enabled/disabled state.
    foreach ($trigger in $targetTriggerStates) {
        $qualifiedName = (Quote-SqlIdentifier ([string] $trigger.schema)) + '.' + (Quote-SqlIdentifier ([string] $trigger.table))
        $triggerName = Quote-SqlIdentifier ([string] $trigger.name)
        $verb = if ([bool] $trigger.disabled) { 'DISABLE' } else { 'ENABLE' }
        $connection.ExecuteNonQuery("$verb TRIGGER $triggerName ON $qualifiedName;") | Out-Null
    }

    # Final exact row-count verification after all post-load changes.
    foreach ($table in $tables) {
        $qualifiedName = (Quote-SqlIdentifier ([string] $table.schema)) + '.' + (Quote-SqlIdentifier ([string] $table.name))
        $targetCount = [string] $connection.ExecuteScalar("SELECT COUNT_BIG(*) FROM $qualifiedName;")
        if ($targetCount -ne [string] $table.rowCount) {
            throw "Final row-count mismatch for $qualifiedName."
        }
    }

    $report.status = 'complete'
    $report.completedUtc = [DateTime]::UtcNow.ToString('o')
    $reportJson = $report | ConvertTo-Json -Depth 10
    Write-Utf8File -Path $reportPath -Content ($reportJson + "`r`n")
    Remove-Item -LiteralPath $incompleteMarker
    Write-Host ''
    Write-Host "Import complete. Report: $reportPath"
    Write-Warning 'Computed columns were recalculated and rowversion/timestamp values were regenerated, as documented in manifest.json.'
}
catch {
    $report.status = 'failed'
    $report.completedUtc = [DateTime]::UtcNow.ToString('o')
    $report.error = $_.Exception.Message
    throw
}
finally {
    $bcpPassword = $null
    $bcpAuthArguments = $null
    $bcpCommonArguments = $null
    $arguments = $null
    try {
        if ($report.status -ne 'complete') {
            $reportJson = $report | ConvertTo-Json -Depth 10
            Write-Utf8File -Path $reportPath -Content ($reportJson + "`r`n")
        }
    }
    catch {
        Write-Warning "Could not write import report '$reportPath': $($_.Exception.Message)"
    }
    if ($null -ne $connection) {
        try { $connection.Disconnect() } catch { }
    }
}
