# One-time setup per clone: enables the tracked hooks in .githooks and seeds the local (never committed) private-terms list.
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    git config core.hooksPath .githooks
    git update-index --chmod=+x .githooks/pre-commit 2>$null
    Write-Host "Hooks enabled: core.hooksPath = $(git config core.hooksPath)"

    $gitDir = (git rev-parse --git-dir).Trim()
    $terms = Join-Path $gitDir 'info\opsdesk-private-terms'
    if (-not (Test-Path $terms)) {
        New-Item -ItemType Directory -Force (Split-Path $terms) | Out-Null
        @(
            '# Your personal terms: one case-insensitive regex per line. Staged changes matching any line are blocked.',
            '# This file lives inside .git and is never committed. Examples (replace with your own):',
            '# my-server\.example\.net',
            '# 10\.20\.30\.',
            '# C:\\Users\\yourname'
        ) | Set-Content $terms -Encoding utf8
        Write-Host "Created $terms - add your hostnames, domains, IP prefixes and usernames."
    }
    Write-Host "Bypass once with: git commit --no-verify    Full solution build: set OPSDESK_HOOK_FULL=1"
}
finally { Pop-Location }
