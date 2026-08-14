#requires -Version 5.1

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$scriptsDirectory = Join-Path $repositoryRoot 'scripts'
$expectedFiles = @(
    (Join-Path $scriptsDirectory 'Export-BcpPackage.ps1'),
    (Join-Path $scriptsDirectory 'Import-BcpPackage.ps1'),
    (Join-Path $scriptsDirectory 'PACKAGE-README.md'),
    (Join-Path $repositoryRoot 'README.md')
)

foreach ($path in $expectedFiles) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required repository file is missing: '$path'."
    }
}

foreach ($scriptPath in @(
    (Join-Path $scriptsDirectory 'Export-BcpPackage.ps1'),
    (Join-Path $scriptsDirectory 'Import-BcpPackage.ps1')
)) {
    $tokens = $null
    $parseErrors = $null
    [void] [Management.Automation.Language.Parser]::ParseFile(
        $scriptPath,
        [ref] $tokens,
        [ref] $parseErrors
    )
    if (@($parseErrors).Count -ne 0) {
        $details = @($parseErrors | ForEach-Object { $_.Message }) -join [Environment]::NewLine
        throw "PowerShell parser errors in '$scriptPath':$([Environment]::NewLine)$details"
    }
}

$exporter = Get-Content -LiteralPath (Join-Path $scriptsDirectory 'Export-BcpPackage.ps1') -Raw
foreach ($companionName in @('Import-BcpPackage.ps1', 'PACKAGE-README.md')) {
    if ($exporter -notmatch [regex]::Escape($companionName)) {
        throw "Exporter does not reference required companion '$companionName'."
    }
}

$gitignore = Get-Content -LiteralPath (Join-Path $repositoryRoot '.gitignore') -Raw
foreach ($sensitivePattern in @('*.bcp', '*.bak', '*.zip', 'manifest.json')) {
    if ($gitignore -notmatch [regex]::Escape($sensitivePattern)) {
        throw ".gitignore does not protect generated package artifact '$sensitivePattern'."
    }
}

Write-Host 'Repository validation passed.' -ForegroundColor Green
