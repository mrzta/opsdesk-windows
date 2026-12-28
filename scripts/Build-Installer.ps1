# Builds the setup program from a published OpsDesk.exe. Needs Inno Setup 6; -InstallTool installs it when it is missing (build machines).
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$SourceDir,
    [Parameter(Mandatory)][string]$OutputDir,
    [switch]$InstallTool
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
function Find-Compiler {
    "${env:ProgramFiles(x86)}", $env:ProgramFiles, "$env:LOCALAPPDATA\Programs" | ForEach-Object { "$_\Inno Setup 6\ISCC.exe" } |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
$iscc = Find-Compiler
if (-not $iscc -and $InstallTool) {
    $setup = Join-Path ([IO.Path]::GetTempPath()) 'innosetup-6.7.4.exe'
    Invoke-WebRequest 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' -OutFile $setup
    # Published by the vendor on that release.
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash
    if ($hash -ne 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c') { throw "Inno Setup has the wrong checksum: $hash" }
    $process = Start-Process $setup '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-' -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Inno Setup could not be installed (exit code $($process.ExitCode))." }
    $iscc = Find-Compiler
}
if (-not $iscc) { throw 'Inno Setup 6 was not found.' }

$source = (Resolve-Path $SourceDir).Path
$output = (New-Item -ItemType Directory -Force $OutputDir).FullName
$repository = [regex]::Match((Get-Content (Join-Path $root 'src/OpsDesk.Core/Updates/UpdateChecker.cs') -Raw), 'RepositoryUrl = "([^"]+)"').Groups[1].Value
& $iscc /Qp "/DAppVersion=$Version" "/DAppUrl=$repository" "/DSourceDir=$source" "/DOutputDir=$output" "/DOutputBaseFilename=OpsDesk-v$Version-win-x64-setup" (Join-Path $root 'installer/OpsDesk.iss')
if ($LASTEXITCODE -ne 0) { throw "The setup program could not be built (exit code $LASTEXITCODE)." }
Get-Item (Join-Path $output "OpsDesk-v$Version-win-x64-setup.exe")
