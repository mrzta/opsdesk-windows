# Version of a GitHub build: MAJOR.MINOR from Package.appxmanifest, PATCH from the run number of .github/workflows/build.yml.
# Run numbers never repeat, so pushes built at the same time get different versions and a re-run keeps its own.
# Run 5 is 2.2.6 (2.2.5 was released by hand). Renaming build.yml restarts the numbers: raise the offset then.
param([Parameter(Mandatory)][ValidateRange(1, 65000)][int]$RunNumber)
$ErrorActionPreference = 'Stop'
$offset = 1
$manifest = [xml](Get-Content (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/OpsDesk.App/Package.appxmanifest') -Raw)
$base = [version]$manifest.Package.Identity.Version
"$($base.Major).$($base.Minor).$($RunNumber + $offset)"
