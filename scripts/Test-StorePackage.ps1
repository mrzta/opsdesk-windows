# Verifies a Store upload (.msixupload) and prints a SHA-256 line.
#   pwsh scripts/Test-StorePackage.ps1 -Package artifacts\store\x.msixupload [-Architectures x64,ARM64] [-Version 2.1.28.0]
# Checks: file is .msixupload holding exactly one .msixbundle (the Store requires a bundle once one was released);
# the bundle holds one .msix per expected architecture and no others; each .msix manifest identity/version/MinVersion/
# architecture; each OpsDesk.exe PE machine type (0x8664 for x64, 0xAA64 for ARM64); no REPLACE placeholders.
param(
    [Parameter(Mandatory)][string]$Package,
    [ValidateSet('x64','ARM64')][string[]]$Architectures = @('x64','ARM64'),
    [string]$Version,
    [string]$MinVersion = '10.0.26100.0'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

if ([IO.Path]::GetExtension($Package) -ne '.msixupload') { throw "Expected a .msixupload, got '$Package'." }
$machines = @{ x64 = 0x8664; ARM64 = 0xAA64 }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('opsdesk-verify-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
try {
    [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path $Package), $tmp)
    $bundles = @(Get-ChildItem $tmp -Recurse -Include *.msixbundle, *.appxbundle)
    if ($bundles.Count -ne 1) { throw "Upload must contain exactly one .msixbundle (found $($bundles.Count)). Partner Center requires a bundle for this app." }
    $bdir = Join-Path $tmp 'bundle'
    [IO.Compression.ZipFile]::ExtractToDirectory($bundles[0].FullName, $bdir)

    [xml]$bm = Get-Content (Join-Path $bdir 'AppxMetadata\AppxBundleManifest.xml') -Raw
    $bns = New-Object System.Xml.XmlNamespaceManager $bm.NameTable
    $bns.AddNamespace('b', $bm.DocumentElement.NamespaceURI)
    $bid = $bm.SelectSingleNode('//b:Identity', $bns)
    if ($Version -and $bid.GetAttribute('Version') -ne $Version) { throw "Bundle version $($bid.GetAttribute('Version')) does not match expected $Version." }

    $inners = @(Get-ChildItem $bdir -Filter *.msix)
    if ($inners.Count -ne $Architectures.Count) { throw "Bundle holds $($inners.Count) .msix packages, expected $($Architectures.Count) ($($Architectures -join ', '))." }
    $rows = @()
    foreach ($Architecture in $Architectures) {
        $inner = $inners | Where-Object { $_.Name -like "*_$($Architecture.ToLower()).msix" } | Select-Object -First 1
        if (-not $inner) { throw "Bundle has no $Architecture .msix." }
        $innerDir = Join-Path $tmp "inner-$Architecture"
        [IO.Compression.ZipFile]::ExtractToDirectory($inner.FullName, $innerDir)
        $raw = Get-Content (Join-Path $innerDir 'AppxManifest.xml') -Raw
        if ($raw -match 'REPLACE') { throw "$Architecture package manifest contains a REPLACE placeholder." }
        [xml]$m = $raw
        $ns = New-Object System.Xml.XmlNamespaceManager $m.NameTable
        $ns.AddNamespace('m', 'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
        $id = $m.SelectSingleNode('//m:Identity', $ns)
        $dep = $m.SelectSingleNode('//m:TargetDeviceFamily', $ns)
        if ($id.GetAttribute('Name') -eq '' -or $id.GetAttribute('Publisher') -eq '') { throw "$Architecture Identity Name/Publisher missing." }
        if ($id.GetAttribute('Name') -ne $bid.GetAttribute('Name') -or $id.GetAttribute('Publisher') -ne $bid.GetAttribute('Publisher')) { throw "$Architecture identity does not match the bundle identity." }
        $ver = $id.GetAttribute('Version')
        if ($Version -and $ver -ne $Version) { throw "$Architecture package version $ver does not match expected $Version." }
        if ($ver -notmatch '^[1-9]\d*\.\d+\.\d+\.0$') { throw "$Architecture package version $ver is not A.B.C.0 with major >= 1." }
        if ($dep.GetAttribute('MinVersion') -ne $MinVersion) { throw "$Architecture MinVersion is $($dep.GetAttribute('MinVersion')), expected $MinVersion." }
        $arch = $id.GetAttribute('ProcessorArchitecture')
        if ($arch -ne $Architecture.ToLower()) { throw "Manifest architecture '$arch' does not match $Architecture." }

        $exe = Join-Path $innerDir 'OpsDesk.exe'
        if (-not (Test-Path $exe)) { throw "OpsDesk.exe not found in the $Architecture package." }
        $bytes = [IO.File]::ReadAllBytes($exe)
        $pe = [BitConverter]::ToInt32($bytes, 0x3C)
        $machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
        if ($machine -ne $machines[$Architecture]) { throw ('{2} PE machine is 0x{0:X4}, expected 0x{1:X4}.' -f $machine, $machines[$Architecture], $Architecture) }
        $nativeCore = Join-Path $innerDir 'opsdesk_core.dll'
        if (-not (Test-Path $nativeCore)) { throw "opsdesk_core.dll Rust native Core is missing from the $Architecture package." }
        $nativeBytes = [IO.File]::ReadAllBytes($nativeCore)
        $nativePe = [BitConverter]::ToInt32($nativeBytes, 0x3C)
        $nativeMachine = [BitConverter]::ToUInt16($nativeBytes, $nativePe + 4)
        if ($nativeMachine -ne $machines[$Architecture]) { throw ('{2} opsdesk_core.dll PE machine is 0x{0:X4}, expected 0x{1:X4}.' -f $nativeMachine, $machines[$Architecture], $Architecture) }
        # A clean Windows has no C++ runtime, so the DLL must carry its own (.cargo/config.toml).
        if ([Text.Encoding]::ASCII.GetString($nativeBytes) -match '(?i)(vcruntime|msvcp)\d+\w*\.dll') { throw "opsdesk_core.dll in the $Architecture package needs $($Matches[0]), which Windows does not include." }
        $rows += [pscustomobject]@{
            Package = $inner.Name; Name = $id.GetAttribute('Name'); Version = $ver; MinVersion = $dep.GetAttribute('MinVersion')
            DeviceFamily = $dep.GetAttribute('Name'); Architecture = $Architecture; PEMachine = ('0x{0:X4}' -f $machine)
        }
    }
    Write-Host "Bundle: $($bundles[0].Name)  Version $($bid.GetAttribute('Version'))"
    $rows | Format-Table -AutoSize | Out-String | Write-Host
    $hash = (Get-FileHash $Package -Algorithm SHA256).Hash.ToLower()
    Write-Host "$hash  $(Split-Path $Package -Leaf)"
}
finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
