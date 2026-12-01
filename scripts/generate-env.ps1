# Create .env from .env.example with freshly generated secrets (Windows).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root '.env'
if (Test-Path $envFile) { throw '.env already exists - refusing to overwrite. Remove it first if you really mean to.' }

function New-RandomBytes([int]$n) {
    $b = New-Object byte[] $n
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    return $b
}
function New-Hex([int]$n) { return -join ((New-RandomBytes $n) | ForEach-Object { $_.ToString('x2') }) }

$values = @{
    'EMPRIT_DB_ADMIN_PASSWORD' = New-Hex 24
    'EMPRIT_DB_OWNER_PASSWORD' = New-Hex 24
    'EMPRIT_DB_APP_PASSWORD'   = New-Hex 24
    'EMPRIT_REDIS_PASSWORD'    = New-Hex 24
    'EMPRIT_SECRET_KEY'        = New-Hex 32
    'EMPRIT_DATA_KEY'          = [Convert]::ToBase64String((New-RandomBytes 32))
}
$lines = Get-Content (Join-Path $root '.env.example') | ForEach-Object {
    $line = $_
    foreach ($k in $values.Keys) { if ($line -match "^$k=") { $line = "$k=$($values[$k])" } }
    $line
}
[IO.File]::WriteAllText($envFile, (($lines -join "`n") + "`n"))
Write-Host 'Wrote .env with new secrets. Store a copy of EMPRIT_DATA_KEY with your backups.'
