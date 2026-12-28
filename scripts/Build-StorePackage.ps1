# Builds the unsigned Microsoft Store upload (Partner Center signs it, so no certificate is needed).
#   pwsh scripts/Build-StorePackage.ps1 [-Version 2.1.28.0] [-Out artifacts\store] [-Platforms x64,ARM64]
# Produces ONE .msixupload holding ONE .msixbundle with an .msix per architecture. The Store requires a bundle
# because earlier submissions shipped one, and a bundle per architecture does not work: every bundle is named
# <Name>_<ver>_Neutral_~, so a second one collides ("two packages with the full name ..."). One multi-arch bundle avoids both.
# The result is verified (identity, version, MinVersion, every architecture, PE machine type) and its SHA-256 printed.
param(
    [string]$Version,
    [ValidateSet('x64','ARM64')][string[]]$Platforms = @('x64','ARM64'),
    [string]$Out = 'artifacts\store',
    [switch]$TestSign
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if ($Version) { & (Join-Path $PSScriptRoot 'Set-StoreIdentity.ps1') -Version $Version | Out-Null; if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { throw 'Set-StoreIdentity failed' } }
    $manifest = Get-Content 'src\OpsDesk.App\Package.appxmanifest' -Raw
    if ($manifest -match 'REPLACE') { throw 'Package.appxmanifest still has REPLACE placeholders: run scripts/Set-StoreIdentity.ps1 with the Partner Center values.' }
    $m0 = [regex]::Match($manifest, '<Identity[^>]*\sVersion="([^"]+)"')
    if (-not $m0.Success -or $m0.Groups[1].Value -notmatch '^[1-9]\d*\.\d+\.\d+\.0$') { throw "Manifest version '$($m0.Groups[1].Value)' is not A.B.C.0 with major >= 1." }
    $expectedVersion = $m0.Groups[1].Value
    # Stamp the assembly with the manifest version so the in-app version matches the Store package.
    $asmArgs = @("-p:Version=$expectedVersion", "-p:AssemblyVersion=$expectedVersion", "-p:FileVersion=$expectedVersion")

    $outDir = Join-Path $root $Out
    if (Test-Path $outDir) { Remove-Item $outDir -Recurse -Force }
    $work = Join-Path $outDir 'work'
    $bundleSrc = Join-Path $work 'bundle-src'
    New-Item -ItemType Directory -Force $bundleSrc | Out-Null

    foreach ($Platform in $Platforms) {
        # Stale Upload/ForBundle manifests from an earlier build (with other identity values) otherwise get packaged.
        foreach ($d in "src/OpsDesk.App/bin/$Platform", "src/OpsDesk.App/obj/$Platform") { $p = Join-Path $root $d; if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
        $platDir = Join-Path $work $Platform
        dotnet build src/OpsDesk.App/OpsDesk.App.csproj -c Release -p:Platform=$Platform -p:RuntimeIdentifier=win-$($Platform.ToLower()) -p:WindowsPackageType=MSIX @asmArgs `
            -p:AppxBundle=Never -p:GenerateAppxPackageOnBuild=true -p:AppxPackageSigningEnabled=false -p:UapAppxPackageBuildMode=SideloadOnly -p:AppxSymbolPackageEnabled=false `
            "-p:AppxPackageDir=$platDir\"
        if ($LASTEXITCODE -ne 0) { throw "MSIX build failed ($Platform)" }
        $msix = Get-ChildItem $platDir -Recurse -Filter "*_$($Platform.ToLower()).msix" | Select-Object -First 1
        if (-not $msix) { throw "No $Platform .msix produced under $platDir." }
        Copy-Item $msix.FullName $bundleSrc
        Write-Host "Built $($msix.Name) ($([Math]::Round($msix.Length / 1MB, 1)) MB)"
    }

    # makeappx ships in the Microsoft.Windows.SDK.BuildTools NuGet package the build just restored (also on CI).
    $nugetRoot = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $env:USERPROFILE '.nuget\packages' }
    $hostArch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    $makeappx = Get-ChildItem (Join-Path $nugetRoot 'microsoft.windows.sdk.buildtools') -Recurse -Filter makeappx.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq $hostArch } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $makeappx) {
        $makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter makeappx.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.Directory.Name -eq $hostArch } | Sort-Object FullName -Descending | Select-Object -First 1
    }
    if (-not $makeappx) { throw 'makeappx.exe not found (Microsoft.Windows.SDK.BuildTools NuGet package or Windows SDK).' }

    $archTag = ($Platforms | ForEach-Object { $_.ToLower() }) -join '_'
    $bundle = Join-Path $work "OpsDesk.App_${expectedVersion}_$archTag.msixbundle"
    & $makeappx.FullName bundle /d $bundleSrc /p $bundle /bv $expectedVersion /o | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'makeappx bundle failed' }

    # A .msixupload is a zip with the bundle at its root (symbol packages are optional and disabled).
    $pkgPath = Join-Path $outDir "OpsDesk.App_${expectedVersion}_${archTag}_bundle.msixupload"
    $zip = [IO.Compression.ZipFile]::Open($pkgPath, [IO.Compression.ZipArchiveMode]::Create)
    try { [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $bundle, (Split-Path $bundle -Leaf), [IO.Compression.CompressionLevel]::NoCompression) | Out-Null }
    finally { $zip.Dispose() }

    $pkg = Get-Item $pkgPath
    Write-Host "Package: $($pkg.FullName) ($([Math]::Round($pkg.Length / 1MB, 1)) MB)"
    & (Join-Path $PSScriptRoot 'Test-StorePackage.ps1') -Package $pkg.FullName -Architectures $Platforms -Version $expectedVersion

    if ($TestSign) {
        Write-Host "For a local install, sign a copy of an .msix in $bundleSrc with a self-signed cert (see docs/STORE.md > Local test)."
    } else {
        Remove-Item $work -Recurse -Force
    }
}
finally { Pop-Location }
