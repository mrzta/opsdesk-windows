# Scans tracked files for credential patterns (same patterns as .githooks/pre-commit). Exit 1 on a hit.
# A line containing the word "allowlist" is exempt.
$ErrorActionPreference = 'Stop'
$pattern = 'AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35}|(password|passwd|secret|token|apikey|api_key)["'']?\s*[:=]\s*["''][^"'' ]{12,}["'']'
$binary = '\.(png|jpg|jpeg|ico|gif|exe|dll|zip|msix|pfx|snk|woff2?|ttf|pri)$'
$hits = @()
$files = @(git ls-files)
if ($LASTEXITCODE -ne 0) { Write-Host 'git ls-files failed; cannot scan.'; exit 2 }
if ($files.Count -eq 0) { Write-Host 'git ls-files returned no files; cannot scan.'; exit 2 }
foreach ($f in $files) {
    if ($f -match $binary -or $f -like 'scripts/Scan-Secrets.ps1' -or $f -like '.githooks/*' -or $f -like 'tests/*') { continue }
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
    $n = 0
    foreach ($line in [System.IO.File]::ReadLines((Resolve-Path -LiteralPath $f))) {
        $n++
        if ($line -match $pattern -and $line -notmatch 'allowlist') { $hits += "${f}:${n}" }
    }
}
if ($hits.Count -gt 0) {
    Write-Host "Possible secrets found (values not printed):"
    $hits | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "Secret scan clean."
