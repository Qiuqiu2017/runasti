# Builds TIHelper.exe with the in-box compiler and packs a release zip.
[CmdletBinding()]
param(
    [string]$Version = '1.0.0'
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dist = Join-Path $root 'dist'
$csc  = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'

if (-not (Test-Path -LiteralPath $csc)) { throw "csc.exe not found: $csc" }
New-Item -ItemType Directory -Path $dist -Force | Out-Null

& $csc /nologo /target:winexe /platform:anycpu /optimize+ `
    /out:"$dist\TIHelper.exe" `
    /r:"$(Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.ServiceProcess.dll')" `
    (Join-Path $root 'TIHelper.cs')
if ($LASTEXITCODE -ne 0) { throw "csc failed: $LASTEXITCODE" }

$zip = Join-Path $dist "runasti-$Version.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
$staging = Join-Path $dist 'staging'
if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $staging 'runasti') -Force | Out-Null

foreach ($f in @('TIHelper.cs', 'Install-TrustedInstaller.ps1', 'Uninstall-TrustedInstaller.ps1',
                 'TrustedInstallerTool.ps1', 'README.md', 'LICENSE')) {
    Copy-Item -LiteralPath (Join-Path $root $f) -Destination (Join-Path $staging 'runasti') -Force
}
Copy-Item -LiteralPath (Join-Path $dist 'TIHelper.exe') -Destination (Join-Path $staging 'runasti') -Force

Compress-Archive -Path (Join-Path $staging 'runasti') -DestinationPath $zip -Force
Remove-Item -LiteralPath $staging -Recurse -Force

Write-Host "built $zip"
