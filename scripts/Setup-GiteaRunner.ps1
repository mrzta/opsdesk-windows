<#
 Sets up (or upgrades) a Windows build machine as a Gitea Actions runner for OpsDesk releases.
 Run in an elevated PowerShell on the build machine:

   .\Setup-GiteaRunner.ps1 -Instance https://git.example.com -Token <registration token>

 - Installs Git, the Windows SDK and Inno Setup with winget when missing (.NET 11 is installed by the workflow).
 - Downloads the latest gitea-runner release from gitea.com and registers it with the label windows-latest:host,
   which matches `runs-on: windows-latest` in .gitea/workflows/release.yml.
 - Runs the daemon from a startup scheduled task as the chosen user, restarted on failure.
 Re-running the script upgrades the runner binary and keeps the existing registration.
#>
param(
    [Parameter(Mandatory)][string]$Instance,
    [string]$Token = $env:GITEA_RUNNER_REGISTRATION_TOKEN,
    [string]$Name = "$env:COMPUTERNAME-win",
    [string]$Labels = 'windows-latest:host',
    [string]$Dir = 'C:\gitea-runner',
    [string]$TaskName = 'GiteaRunner',
    [ValidateSet('User', 'System')][string]$RunAs = 'System',
    [switch]$SkipPrereqs
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script from an elevated PowerShell.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

function Install-IfMissing([string]$Id, [scriptblock]$Present) {
    if (& $Present) { Write-Host "[ok] $Id already installed"; return }
    Write-Host "[..] Installing $Id"
    winget install --id $Id -e --silent --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) { throw "winget failed to install $Id (exit $LASTEXITCODE)" }
}

if (-not $SkipPrereqs) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget is required (install "App Installer" from the Microsoft Store) or pass -SkipPrereqs.' }
    Install-IfMissing 'Git.Git' { Test-Path "$env:ProgramFiles\Git\cmd\git.exe" }
    Install-IfMissing 'Microsoft.WindowsSDK.10.0.26100' { Test-Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin" }
    Install-IfMissing 'JRSoftware.InnoSetup' { (Test-Path "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") -or (Test-Path "$env:ProgramFiles\Inno Setup 6\ISCC.exe") }
}

# Latest runner release (the project was renamed from act_runner to gitea-runner).
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$rel = Invoke-RestMethod 'https://gitea.com/api/v1/repos/gitea/runner/releases/latest'
$asset = $rel.assets | Where-Object { $_.name -eq "gitea-runner-$($rel.tag_name.TrimStart('v'))-windows-$arch.exe" } | Select-Object -First 1
if (-not $asset) { throw "No windows-$arch runner asset found in release $($rel.tag_name)." }
Write-Host "[..] Latest runner: $($rel.tag_name)"

New-Item $Dir -ItemType Directory -Force | Out-Null
$exe = Join-Path $Dir 'gitea-runner.exe'
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue; Start-Sleep 2 }
Get-Process gitea-runner -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | Stop-Process -Force

$tmp = "$exe.download"
Invoke-WebRequest $asset.browser_download_url -OutFile $tmp
Move-Item $tmp $exe -Force
$ver = (& $exe --version) -join ' '
Write-Host "[ok] Installed $ver"

Push-Location $Dir
try {
    if (Test-Path (Join-Path $Dir '.runner')) {
        Write-Host '[ok] Already registered (.runner exists); keeping the existing registration.'
    }
    else {
        if (-not $Token) { throw 'Pass -Token (repo/org/admin Settings > Actions > Runners > Create new runner).' }
        & $exe register --no-interactive --instance $Instance --token $Token --name $Name --labels $Labels
        if ($LASTEXITCODE -ne 0) { throw 'Runner registration failed.' }
    }
}
finally { Pop-Location }

$action = New-ScheduledTaskAction -Execute $exe -Argument 'daemon' -WorkingDirectory $Dir
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
if ($RunAs -eq 'System') {
    $principalArgs = @{ Principal = (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) }
}
else {
    # Per-user run keeps the workflow's %USERPROFILE%\.dotnet install in a normal profile; needs the account's real password
    # (PIN-only or passwordless accounts fail: use -RunAs System instead).
    $cred = Get-Credential -UserName "$env:USERDOMAIN\$env:USERNAME" -Message 'Account the runner runs as (Windows password)'
    $principalArgs = @{ User = $cred.UserName; Password = $cred.GetNetworkCredential().Password; RunLevel = 'Highest' }
}
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings @principalArgs -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Start-Sleep 5
Write-Host "[ok] Task '$TaskName' state: $((Get-ScheduledTask -TaskName $TaskName).State)"
Write-Host "Runner '$Name' should now show as Idle in Gitea (Settings > Actions > Runners). Update later by re-running this script."
