# EMPRIT installer (Windows, Docker Desktop).
#
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Email you@example.com -Name "Your Name" -PublicUrl https://emprit.example.com
#
# 1) checks dependencies and installs Docker Desktop with winget when missing (then asks you to start it and re-run)
# 2) creates .env with fresh secrets  3) builds and starts the stack
# 4) creates the first Superadmin with a TEMPORARY password, shown once in this window (never written to a file).
#    It must be replaced at first sign-in after mandatory MFA enrolment and expires unused after -ValidHours.
param(
    [string]$Email = "",
    [string]$Name = "",
    [string]$PublicUrl = "",
    [int]$ValidHours = 24,
    [switch]$SkipDeps
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Say([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Info([string]$m) { Write-Host "   $m" }
function Fail([string]$m) { Write-Host "`nERROR: $m" -ForegroundColor Red; exit 1 }

# ------------------------------------------------------------------ 1. dependencies
Say 'Checking dependencies'
$docker = Get-Command docker -ErrorAction SilentlyContinue
$composeOk = $false
if ($docker) { docker compose version *> $null; $composeOk = ($LASTEXITCODE -eq 0) }
if (-not ($docker -and $composeOk)) {
    if ($SkipDeps) { Fail 'Docker Desktop with Compose v2 is required.' }
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if (-not $winget) { Fail 'Docker Desktop is not installed and winget is unavailable. Install Docker Desktop from https://docs.docker.com/desktop/ and re-run.' }
    Info 'Docker Desktop not found: installing with winget (administrator approval may be requested)'
    winget install -e --id Docker.DockerDesktop --accept-package-agreements --accept-source-agreements
    Info 'Docker Desktop installed. Start Docker Desktop (a sign-out/restart may be required for WSL 2), then run this installer again.'
    exit 0
}
docker info *> $null
if ($LASTEXITCODE -ne 0) { Fail 'Docker Desktop is installed but not running. Start it and re-run.' }
Info ("Docker " + (docker version --format '{{.Server.Version}}') + " with Compose " + (docker compose version --short))

# ------------------------------------------------------------------ 2. configuration
Say 'Configuration'
$envFile = Join-Path $root '.env'
if (Test-Path $envFile) { Info '.env exists: keeping its secrets' }
else { & (Join-Path $PSScriptRoot 'generate-env.ps1') | Out-Null; Info 'generated .env with new secrets. Keep a copy of EMPRIT_DATA_KEY with your backups.' }
if (-not $PublicUrl) {
    $cur = (Select-String -Path $envFile -Pattern '^EMPRIT_PUBLIC_URL=(.*)$').Matches[0].Groups[1].Value
    $PublicUrl = Read-Host "   Public URL users will open [$cur]"
}
if ($PublicUrl) {
    if ($PublicUrl -notmatch '^https://') { Fail 'The public URL must start with https://' }
    $h = ([Uri]$PublicUrl).Host
    $content = (Get-Content $envFile) -replace '^EMPRIT_PUBLIC_URL=.*', "EMPRIT_PUBLIC_URL=$PublicUrl" -replace '^EMPRIT_TLS_CN=.*', "EMPRIT_TLS_CN=$h"
    [IO.File]::WriteAllText($envFile, (($content -join "`n") + "`n"))
    Info "public URL: $PublicUrl"
}

# ------------------------------------------------------------------ 3. build and start
Say 'Building and starting EMPRIT (first build takes several minutes)'
docker compose up -d --build
if ($LASTEXITCODE -ne 0) { Fail 'docker compose up failed' }
Info 'waiting for the services to become healthy'
for ($i = 0; $i -lt 120; $i++) {
    $ok = (docker compose ps --format '{{.Service}} {{.Status}}' | Where-Object { $_ -match '^(api|web|worker) .*\(healthy\)' }).Count
    if ($ok -ge 3) { break }
    Start-Sleep -Seconds 5
}
if ($ok -lt 3) { docker compose ps; Fail 'services did not become healthy within 10 minutes (see: docker compose logs api)' }
Info 'all core services are healthy'

# ------------------------------------------------------------------ 4. first Superadmin
Say 'First Superadmin'
$created = $false
$existing = docker compose exec -T api python -c "from sqlalchemy import func, select; from app.db import system_tx; from app.models import User`nwith system_tx() as db: print(db.scalar(select(func.count()).select_from(User).where(User.role == 'superadmin')))" | Select-Object -Last 1
if ([int]$existing -gt 0) {
    Info 'a Superadmin already exists: none created. Additional administrators are invited from User Management.'
} else {
    if (-not $Email) { $Email = Read-Host '   Superadmin email' }
    if (-not $Name) { $Name = Read-Host '   Superadmin full name' }
    if (-not $Email -or -not $Name) { Fail 'Email and name are required for the first Superadmin.' }
    Write-Host ''
    docker compose exec -T api python -m app.cli create-superadmin --email $Email --name $Name --temporary-password --valid-hours $ValidHours --if-none
    $created = $true
}

$url = (Select-String -Path $envFile -Pattern '^EMPRIT_PUBLIC_URL=(.*)$').Matches[0].Groups[1].Value
Say 'Done'
Info "Open: $url"
if ($created) { Info 'Sign in with the email and temporary password above, enrol MFA, then set your own password.' }
Info 'Before production: scripts/preflight.sh (TLS certificate, SMTP, backups) - see docs/operations.md'
