param(
    [Parameter(Mandatory = $true)]
    [string]$BackupFile
)

$ErrorActionPreference = "Stop"
if ($env:CONFIRM_RESTORE -ne "YES") {
    throw "Restore replaces database objects. Set the CONFIRM_RESTORE environment variable to YES before continuing."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
$temporaryPath = $null
try {
    $resolvedBackup = (Resolve-Path $BackupFile).Path
    if (-not (Test-Path -LiteralPath $resolvedBackup -PathType Leaf)) {
        throw "Backup file not found: $BackupFile"
    }

    $checksumPath = "$resolvedBackup.sha256"
    if (Test-Path -LiteralPath $checksumPath) {
        $expected = ((Get-Content -Raw $checksumPath).Trim() -split '\s+')[0].ToLowerInvariant()
        $actual = (Get-FileHash -Algorithm SHA256 $resolvedBackup).Hash.ToLowerInvariant()
        if ($expected -ne $actual) { throw "Backup checksum verification failed." }
    }
    else {
        Write-Warning "No checksum sidecar found; backup integrity cannot be verified."
    }

    $sourcePath = $resolvedBackup
    if ($resolvedBackup.EndsWith(".gpg", [StringComparison]::OrdinalIgnoreCase)) {
        $temporaryPath = Join-Path ([System.IO.Path]::GetTempPath()) ("microservices-restore-" + [guid]::NewGuid() + ".dump")
        gpg --batch --yes --decrypt --output $temporaryPath $resolvedBackup
        if ($LASTEXITCODE -ne 0) { throw "GPG decryption failed." }
        $sourcePath = $temporaryPath
    }

    $containerId = (docker compose ps -q database).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($containerId)) {
        throw "The database container is not running. Start it with: docker compose up -d database"
    }
    $containerPath = "/tmp/microservices-restore-$([guid]::NewGuid()).dump"
    docker cp $sourcePath "${containerId}:$containerPath"
    if ($LASTEXITCODE -ne 0) { throw "Could not copy the backup into the database container." }

    Write-Host "Stopping application services before restore..."
    docker compose stop auth-service user-service
    if ($LASTEXITCODE -ne 0) { throw "Could not stop application services." }

    Write-Host "Restoring PostgreSQL database..."
    docker compose exec -T database pg_restore --clean --if-exists --no-owner --no-privileges --exit-on-error --single-transaction -U microservices -d microservices $containerPath
    if ($LASTEXITCODE -ne 0) { throw "pg_restore failed. Application services remain stopped; inspect PostgreSQL before restarting." }

    docker compose exec -T database rm -f $containerPath | Out-Null
    docker compose start auth-service user-service
    if ($LASTEXITCODE -ne 0) { throw "Database restored, but application services did not restart successfully." }
    Write-Host "Database restore completed."
}
finally {
    if ($temporaryPath -and (Test-Path -LiteralPath $temporaryPath)) {
        Remove-Item -Force $temporaryPath
    }
    Pop-Location
}
