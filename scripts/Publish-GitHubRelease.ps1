# Publishes the files in -Assets as GitHub release v<Version> for the checked-out commit. Used by .github/workflows/build.yml.
# Needs gh (GH_TOKEN, GH_REPO), the full git history and tags. -DryRun writes the notes and checksums and publishes nothing.
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$Assets,
    [string]$Branch = '',
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$tag = "v$Version"
$sha = git rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Not a git checkout.' }

$exe = Get-Item (Join-Path $Assets "OpsDesk-$tag-win-x64.exe")
$setup = Get-Item (Join-Path $Assets "OpsDesk-$tag-win-x64-setup.exe")
$store = Get-Item (Join-Path $Assets "OpsDesk.App_$Version.0_x64_arm64_bundle.msixupload")
$sums = Join-Path $Assets 'SHA256SUMS.txt'
$manifests = Join-Path ([IO.Path]::GetTempPath()) "opsdesk-manifests-$Version"
& "$PSScriptRoot/New-PackageManifests.ps1" -Version $Version -StandaloneSha256 (Get-FileHash $exe -Algorithm SHA256).Hash -OutDir $manifests 3>$null 6>$null
$scoop = Copy-Item (Join-Path $manifests 'scoop/opsdesk.json') $Assets -PassThru
$lines = $setup, $exe, $store, $scoop | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)" }
[IO.File]::WriteAllText($sums, ($lines -join "`n") + "`n")

function Get-HighestTag([string[]]$Tags) {
    $Tags | Where-Object { $_ -match '^v\d+\.\d+\.\d+$' -and $_ -ne $tag } | Sort-Object { [version]$_.Substring(1) } | Select-Object -Last 1
}

$notes = @()
$section = [regex]::Match((Get-Content RELEASE_NOTES.md -Raw -Encoding utf8), "(?ms)^### What's new \($([regex]::Escape($tag))\).*?(?=^### |\z)")
if ($section.Success) { $notes += $section.Value.Trim(), '' }

$previous = Get-HighestTag (git tag --merged HEAD)
$range = if ($previous) { "$previous..HEAD" } else { 'HEAD' }
$changes = @(git log -n 100 --format='%H' $range | ForEach-Object {
    $subject = git log -1 --format='%s' $_
    # A merged pull request is listed by its title, which GitHub puts in the body.
    if ($subject -like 'Merge pull request*') { $title = git log -1 --format='%b' $_ | Where-Object { $_ } | Select-Object -First 1; if ($title) { $subject = $title } }
    # The zero-width space stops an @name in a commit from notifying someone.
    '- ' + $subject.Replace('@', "@$([char]0x200B)")
} | Select-Object -Unique)
$notes += $(if ($previous) { "### Changes since $previous" } else { '### Changes' }), ''
$notes += $(if ($changes) { $changes } else { '- No code changes.' })
$from = if ($Branch) { " on ``$Branch``" } else { '' }
$notes += '', '### Downloads', '',
    "- **``$($setup.Name)``**: installs the app. For 64-bit Intel/AMD Windows 11 (24H2 or newer).",
    "- **``$($exe.Name)``**: the same app in one file, without installing it.",
    "- **``$($scoop.Name)``**: for [Scoop](https://scoop.sh).",
    "- **``$($store.Name)``**: for Microsoft Partner Center only. It is unsigned and cannot be installed directly.",
    '- **`SHA256SUMS.txt`**: checksums of these files.', '',
    'The app is not code-signed, so Windows SmartScreen may ask before the first start. Installed copies find this version by themselves.', '',
    "Built from ``$($sha.Substring(0, 7))``$from."
$notesFile = Join-Path ([IO.Path]::GetTempPath()) "opsdesk-notes-$Version.md"
[IO.File]::WriteAllText($notesFile, ($notes -join "`n") + "`n")
if ($DryRun) { Get-Content $notesFile -Encoding utf8; return }

# Installed copies offer the release marked "Latest": only main gets that mark, and a slower, older build must not take it from a newer one.
$released = gh release list --limit 100 --exclude-drafts --exclude-pre-releases --json tagName --jq '.[].tagName'
if ($LASTEXITCODE -ne 0) { throw 'Could not list the releases.' }
$highest = Get-HighestTag $released
$latest = ($Branch -eq 'main' -and (-not $highest -or [version]$Version -gt [version]$highest.Substring(1))).ToString().ToLowerInvariant()

gh release create $tag $setup.FullName $exe.FullName $store.FullName $scoop.FullName $sums --target $sha --title "OpsDesk $tag" --notes-file $notesFile "--latest=$latest"
if ($LASTEXITCODE -ne 0) { throw "Release $tag was not published." }
Write-Host "Published $tag (latest: $latest)."
