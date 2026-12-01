<#
.SYNOPSIS
Generates WinGet (v1.6.0 multi-file) and Scoop manifests wired to OpsDesk release SHA-256 digests.

.EXAMPLE
# Generate from local CI artifacts/dist/SHA256SUMS.txt
pwsh scripts/New-PackageManifests.ps1 -Version 1.0.9 -ChecksumsFile artifacts/dist/SHA256SUMS.txt

.EXAMPLE
# Fetch the live latest release + SHA256SUMS.txt from the project feed
pwsh scripts/New-PackageManifests.ps1 -FromLatestRelease
#>
param(
    [string]$Version,
    [string]$RepoUrl,
    # Official site: links the release downloads and serves /download/<tag>/<file> redirects to them (winget InstallerUrl must be on the package domain).
    [string]$SiteUrl = 'https://opsdesk.tools',
    # chocolatey.org username(s) of the package maintainer(s), comma-separated.
    [string]$ChocolateyOwners = 'opsdesk',
    [string]$LatestReleaseApi,
    [string]$ChecksumsFile,
    [string]$InstallerSha256,
    [string]$StandaloneSha256,
    [string]$ReleaseDate = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'),
    [string]$OutDir = 'artifacts\manifests',
    [switch]$FromLatestRelease,
    [switch]$PackChocolatey
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$checkerCs = Get-Content (Join-Path $root 'src\OpsDesk.Core\Updates\UpdateChecker.cs') -Raw

$repoExplicit = $PSBoundParameters.ContainsKey('RepoUrl') -and -not [string]::IsNullOrWhiteSpace($RepoUrl)
if (-not $repoExplicit) {
    if ($checkerCs -match 'RepositoryUrl\s*=\s*"([^"]+)"') { $RepoUrl = $Matches[1] }
    else { throw 'Could not read RepositoryUrl from UpdateChecker.cs; pass -RepoUrl explicitly.' }
}
$RepoUrl = $RepoUrl.TrimEnd('/')

if (-not $LatestReleaseApi) {
    if (-not $repoExplicit -and $checkerCs -match 'LatestReleaseApi\s*=\s*"([^"]+)"') { $LatestReleaseApi = $Matches[1] }
    else {
        $u = [Uri]$RepoUrl
        $path = $u.AbsolutePath.Trim('/')
        $LatestReleaseApi = if ($u.Host -ieq 'github.com') { "https://api.github.com/repos/$path/releases/latest" } else { "$($u.Scheme)://$($u.Authority)/api/v1/repos/$path/releases/latest" }
    }
}

function Parse-Checksums([string]$Text) {
    $map = @{}
    foreach ($raw in ($Text -split "`r?`n")) {
        $line = $raw.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $name = [System.IO.Path]::GetFileName(($Matches[2].Trim() -replace '\\', '/'))
            $map[$name.ToLowerInvariant()] = $Matches[1].ToLowerInvariant()
        }
    }
    return $map
}

if ($FromLatestRelease) {
    $headers = @{ 'User-Agent' = 'OpsDesk-manifest-generator'; 'Accept' = 'application/json' }
    $rel = Invoke-RestMethod -Method Get -Uri $LatestReleaseApi -Headers $headers
    if (-not $Version) { $Version = ($rel.tag_name -replace '^[vV]', '') -replace '[-+].*$', '' }
    if ($rel.published_at) {
        $ReleaseDate = ([DateTimeOffset]::Parse($rel.published_at)).UtcDateTime.ToString('yyyy-MM-dd')
    }
    $sumAsset = $rel.assets | Where-Object { $_.name -ieq 'SHA256SUMS.txt' -or $_.name -ieq 'SHA256SUMS' } | Select-Object -First 1
    if (-not $sumAsset) { throw "Release $($rel.tag_name) has no SHA256SUMS.txt asset." }
    $sumText = Invoke-RestMethod -Method Get -Uri $sumAsset.browser_download_url -Headers @{ 'User-Agent' = 'OpsDesk-manifest-generator' }
    $sums = Parse-Checksums ([string]$sumText)
}
elseif ($ChecksumsFile) {
    $resolved = if ([System.IO.Path]::IsPathRooted($ChecksumsFile)) { $ChecksumsFile } else { Join-Path $root $ChecksumsFile }
    if (-not (Test-Path $resolved)) { throw "Checksums file not found: $resolved" }
    $sums = Parse-Checksums (Get-Content $resolved -Raw)
}
else {
    $sums = @{}
}

if (-not $Version) { throw 'Pass -Version (e.g. 1.0.9) or -FromLatestRelease.' }
$cleanVersion = ($Version.Trim() -replace '^[vV]', '') -replace '[-+].*$', ''
if ($cleanVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid semantic version '$Version' (expected Major.Minor.Patch)." }
$tag = "v$cleanVersion"

$setupAssetName = "OpsDesk-$tag-win-x64-setup.exe".ToLowerInvariant()
$exeAssetName   = "OpsDesk-$tag-win-x64.exe".ToLowerInvariant()

if (-not $InstallerSha256 -and $sums.ContainsKey($setupAssetName)) { $InstallerSha256 = $sums[$setupAssetName] }
if (-not $StandaloneSha256 -and $sums.ContainsKey($exeAssetName))  { $StandaloneSha256 = $sums[$exeAssetName] }

if (-not $StandaloneSha256 -or $StandaloneSha256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw "Missing or invalid 64-char SHA-256 for OpsDesk-$tag-win-x64.exe."
}

$outRoot = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $root $OutDir }
if (Test-Path $outRoot) { Remove-Item $outRoot -Recurse -Force }
New-Item -ItemType Directory -Force -Path $outRoot | Out-Null

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

# 1. Scoop manifest (opsdesk.json — 4-space Scoop bucket formatting across PS 5.1 and PS 7+)
$scoopDir = Join-Path $outRoot 'scoop'
New-Item -ItemType Directory -Force -Path $scoopDir | Out-Null
$scoopPath = Join-Path $scoopDir 'opsdesk.json'
$hashLower = $StandaloneSha256.ToLowerInvariant()
$scoopJson = @"
{
    "version": "$cleanVersion",
    "description": "Agentless Windows console for operating Linux servers over SSH.",
    "homepage": "$RepoUrl",
    "license": "MIT",
    "architecture": {
        "64bit": {
            "url": "$RepoUrl/releases/download/$tag/OpsDesk-$tag-win-x64.exe#/OpsDesk.exe",
            "hash": "$hashLower"
        }
    },
    "bin": "OpsDesk.exe",
    "shortcuts": [
        [
            "OpsDesk.exe",
            "OpsDesk"
        ]
    ],
    "checkver": {
        "url": "$LatestReleaseApi",
        "jsonpath": "`$.tag_name",
        "regex": "v([\\d.]+)"
    },
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "$RepoUrl/releases/download/v`$version/OpsDesk-v`$version-win-x64.exe#/OpsDesk.exe",
                "hash": {
                    "url": "`$baseurl/SHA256SUMS.txt",
                    "regex": "(?m)^([a-fA-F0-9]{64})\\s+OpsDesk-v`$version-win-x64\\.exe`$"
                }
            }
        }
    }
}
"@ -replace "`r`n", "`n"
$scoopJson += "`n"
$null = $scoopJson | ConvertFrom-Json # validate JSON syntax before writing
[System.IO.File]::WriteAllText($scoopPath, $scoopJson, $utf8NoBom)
Write-Host "Wrote Scoop manifest: $scoopPath"

# 2. WinGet v1.6.0 manifests (when installer SHA-256 is available)
if ($InstallerSha256 -and $InstallerSha256 -match '^[0-9a-fA-F]{64}$') {
    $id = 'OpsDesk.OpsDesk'
    $wingetDir = Join-Path $outRoot "winget\manifests\o\OpsDesk\OpsDesk\$cleanVersion"
    New-Item -ItemType Directory -Force -Path $wingetDir | Out-Null

    $versionYaml = @(
        '# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json',
        '',
        "PackageIdentifier: $id",
        "PackageVersion: $cleanVersion",
        'DefaultLocale: en-GB',
        'ManifestType: version',
        'ManifestVersion: 1.6.0',
        ''
    ) -join "`n"

    $localeYaml = @(
        '# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json',
        '',
        "PackageIdentifier: $id",
        "PackageVersion: $cleanVersion",
        'PackageLocale: en-GB',
        'Publisher: OpsDesk',
        "PublisherUrl: $SiteUrl/",
        "PublisherSupportUrl: $SiteUrl/support.html",
        "PrivacyUrl: $SiteUrl/privacy.html",
        'PackageName: OpsDesk',
        "PackageUrl: $SiteUrl/",
        'License: MIT',
        "LicenseUrl: $(if (([Uri]$RepoUrl).Host -ieq 'github.com') { "$RepoUrl/raw/main" } else { "$RepoUrl/raw/branch/main" })/LICENSE",
        'ShortDescription: Agentless Windows console for operating Linux servers over SSH.',
        'Description: Free Windows desktop console for operating Linux servers over SSH - live host telemetry, Docker and Compose, restic/borg backups, TLS certificates and read-only DNS, security posture checks, Proxmox, SFTP/S3 transfers, monitors and alerts. Nothing installed on your servers, no account and no telemetry.',
        'Moniker: opsdesk',
        'Tags:',
        '- backup',
        '- devops',
        '- docker',
        '- homelab',
        '- linux',
        '- monitoring',
        '- proxmox',
        '- restic',
        '- server',
        '- sftp',
        '- ssh',
        '- sysadmin',
        "ReleaseNotesUrl: $RepoUrl/releases/tag/$tag",
        'ManifestType: defaultLocale',
        'ManifestVersion: 1.6.0',
        ''
    ) -join "`n"

    $installerYaml = @(
        '# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json',
        '',
        "PackageIdentifier: $id",
        "PackageVersion: $cleanVersion",
        'Platform:',
        '- Windows.Desktop',
        'MinimumOSVersion: 10.0.26100.0',
        'InstallerType: inno',
        'Scope: user',
        'InstallModes:',
        '- interactive',
        '- silent',
        '- silentWithProgress',
        'UpgradeBehavior: install',
        "ReleaseDate: $ReleaseDate",
        'AppsAndFeaturesEntries:',
        "- ProductCode: '{8F6C8C4E-5B91-4B3C-9B83-2A6D7D4E91A2}_is1'",
        '  InstallerType: inno',
        'Installers:',
        '- Architecture: x64',
        "  InstallerUrl: $SiteUrl/download/$tag/OpsDesk-$tag-win-x64-setup.exe",
        "  InstallerSha256: $($InstallerSha256.ToUpperInvariant())",
        'ManifestType: installer',
        'ManifestVersion: 1.6.0',
        ''
    ) -join "`n"

    [System.IO.File]::WriteAllText((Join-Path $wingetDir "$id.yaml"), $versionYaml, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $wingetDir "$id.locale.en-GB.yaml"), $localeYaml, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $wingetDir "$id.installer.yaml"), $installerYaml, $utf8NoBom)
    Write-Host "Wrote WinGet manifests: $wingetDir"

    # 3. Chocolatey package (opsdesk.nuspec + tools/*, and optional opsdesk.<version>.nupkg via choco pack)
    $chocoDir = Join-Path $outRoot 'chocolatey'
    $chocoTools = Join-Path $chocoDir 'tools'
    New-Item -ItemType Directory -Force -Path $chocoTools | Out-Null

    $installerUrl = "$RepoUrl/releases/download/$tag/OpsDesk-$tag-win-x64-setup.exe"
    $installerUrlPs = $installerUrl.Replace("'", "''")
    $installerHashLower = $InstallerSha256.ToLowerInvariant()
    $xmlRepo = [System.Security.SecurityElement]::Escape($RepoUrl)
    $isGitHub = ([Uri]$RepoUrl).Host -ieq 'github.com'
    $rawBase = if ($isGitHub) { "$RepoUrl/raw/main" } else { "$RepoUrl/raw/branch/main" }
    $docsBase = if ($isGitHub) { "$RepoUrl/blob/main" } else { "$RepoUrl/src/branch/main" }
    $xmlRaw = [System.Security.SecurityElement]::Escape($rawBase)
    $xmlDocs = [System.Security.SecurityElement]::Escape($docsBase)

    $nuspecXml = @"
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>opsdesk</id>
    <version>$cleanVersion</version>
    <packageSourceUrl>$xmlDocs/docs/PACKAGES.md</packageSourceUrl>
    <owners>$([System.Security.SecurityElement]::Escape($ChocolateyOwners))</owners>
    <title>OpsDesk</title>
    <authors>OpsDesk</authors>
    <projectUrl>$([System.Security.SecurityElement]::Escape($SiteUrl))/</projectUrl>
    <iconUrl>$([System.Security.SecurityElement]::Escape($SiteUrl))/assets/opsdesk-icon.png</iconUrl>
    <copyright>Copyright (c) 2026 OpsDesk contributors</copyright>
    <licenseUrl>$xmlRaw/LICENSE</licenseUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <projectSourceUrl>$xmlRepo</projectSourceUrl>
    <docsUrl>$xmlDocs/README.md</docsUrl>
    <bugTrackerUrl>$xmlRepo/issues</bugTrackerUrl>
    <tags>opsdesk ssh linux docker homelab sysadmin devops monitoring backup restic proxmox sftp</tags>
    <summary>Agentless Windows console for operating Linux servers over SSH.</summary>
    <description><![CDATA[Free Windows desktop console for operating Linux servers over SSH: live host telemetry, Docker and Compose, restic/borg backups, TLS certificates and read-only DNS, security posture checks, Proxmox, SFTP/S3 transfers, monitors and alerts. Nothing installed on your servers, no account and no telemetry.]]></description>
    <releaseNotes>$xmlRepo/releases/tag/$tag</releaseNotes>
  </metadata>
  <files>
    <file src="tools\**" target="tools" />
  </files>
</package>
"@ -replace "`r`n", "`n"
    $nuspecXml += "`n"

    $chocoInstall = @"
`$ErrorActionPreference = 'Stop'

`$packageArgs = @{
  packageName    = `$env:ChocolateyPackageName
  fileType       = 'EXE'
  url64bit       = '$installerUrlPs'
  checksum64     = '$installerHashLower'
  checksumType64 = 'sha256'
  # Chocolatey installs machine-wide; the Inno installer defaults to per-user, /ALLUSERS selects Program Files.
  silentArgs     = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /ALLUSERS'
  validExitCodes = @(0)
  softwareName   = 'OpsDesk*'
}

Install-ChocolateyPackage @packageArgs
"@ -replace "`r`n", "`n"
    $chocoInstall += "`n"

    $chocoUninstall = @'
$ErrorActionPreference = 'Stop'

$packageName = $env:ChocolateyPackageName
[array]$key = Get-UninstallRegistryKey -SoftwareName 'OpsDesk*'

if ($key.Count -eq 1) {
  $key | ForEach-Object {
    $file = ($_.UninstallString -replace '^"([^"]+)".*$', '$1').Trim()
    Uninstall-ChocolateyPackage `
      -PackageName $packageName `
      -FileType 'EXE' `
      -SilentArgs '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' `
      -ValidExitCodes @(0) `
      -File $file
  }
} elseif ($key.Count -eq 0) {
  Write-Warning "$packageName has already been uninstalled by other means."
} else {
  Write-Warning "$($key.Count) matches found for OpsDesk; skipping uninstall to prevent accidental data loss."
}
'@ -replace "`r`n", "`n"
    $chocoUninstall += "`n"

    $verificationTxt = @"
VERIFICATION
Verification is intended to assist Chocolatey moderators and community users in verifying that this package's contents are trustworthy.

1. Download the upstream x64 Inno Setup installer:
   $installerUrl
2. Download the official release checksum list:
   $RepoUrl/releases/download/$tag/SHA256SUMS.txt
3. Verify the SHA-256 digest matches:
   Installer: OpsDesk-$tag-win-x64-setup.exe
   SHA-256:   $installerHashLower
4. License: MIT ($rawBase/LICENSE)
"@ -replace "`r`n", "`n"
    $verificationTxt += "`n"

    $nuspecPath = Join-Path $chocoDir 'opsdesk.nuspec'
    $null = [xml]$nuspecXml # validate XML syntax before writing
    [System.IO.File]::WriteAllText($nuspecPath, $nuspecXml, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $chocoTools 'chocolateyinstall.ps1'), $chocoInstall, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $chocoTools 'chocolateyuninstall.ps1'), $chocoUninstall, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $chocoTools 'VERIFICATION.txt'), $verificationTxt, $utf8NoBom)
    Write-Host "Wrote Chocolatey manifests: $chocoDir"

    if ($PackChocolatey) {
        $chocoCandidates = @(
            (Get-Command choco.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
            "$env:ProgramData\chocolatey\bin\choco.exe"
        ) | Where-Object { $_ -and (Test-Path $_) }
        $chocoExe = $chocoCandidates | Select-Object -First 1
        if ($chocoExe) {
            & $chocoExe pack $nuspecPath --outputdirectory $chocoDir
            if ($LASTEXITCODE -ne 0) { throw 'choco pack failed' }
            $nupkg = Get-ChildItem $chocoDir -Filter '*.nupkg' | Select-Object -First 1
            if ($nupkg) { Write-Host "Packed Chocolatey package: $($nupkg.FullName)" }
        }
        else {
            Write-Warning 'choco.exe not found on PATH; wrote Chocolatey source files without .nupkg.'
        }
    }
}
else {
    Write-Warning 'Installer SHA-256 not provided; skipped WinGet and Chocolatey installer manifest generation.'
}
