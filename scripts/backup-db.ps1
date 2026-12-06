$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $requireEncryption = if ($env:REQUIRE_ENCRYPTION) { $env:REQUIRE_ENCRYPTION } else { "1" }
    $recipient = $env:BACKUP_ENCRYPTION_RECIPIENT
    if ($requireEncryption -eq "1" -and [string]::IsNullOrWhiteSpace($recipient)) {
        throw "Set BACKUP_ENCRYPTION_RECIPIENT to a trusted GPG public-key recipient. For local development only, set REQUIRE_ENCRYPTION=0."
    }

    $containerId = (docker compose ps -q database).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($containerId)) {
        throw "The database container is not running. Start it with: docker compose up -d database"
    }

    $backupDir = if ($env:BACKUP_DIR) { $env:BACKUP_DIR } else { Join-Path $repoRoot "backups" }
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $containerPath = "/tmp/microservices-$timestamp.dump"
    $dumpPath = Join-Path $backupDir "microservices-$timestamp.dump"

    docker compose exec -T database sh -c "pg_dump -U microservices -d microservices -Fc -f '$containerPath'"
    if ($LASTEXITCODE -ne 0) { throw "pg_dump failed." }

    docker cp "${containerId}:$containerPath" $dumpPath
    if ($LASTEXITCODE -ne 0) { throw "Could not copy the database dump from the container." }
    docker compose exec -T database rm -f $containerPath | Out-Null

    $outputPath = $dumpPath
    if (-not [string]::IsNullOrWhiteSpace($recipient)) {
        $encryptedPath = "$dumpPath.gpg"
        gpg --batch --yes --encrypt --recipient $recipient --output $encryptedPath $dumpPath
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -Force $dumpPath
            throw "GPG encryption failed."
        }
        Remove-Item -Force $dumpPath
        $outputPath = $encryptedPath
    }

    $hash = (Get-FileHash -Algorithm SHA256 $outputPath).Hash.ToLowerInvariant()
    "$hash  $(Split-Path -Leaf $outputPath)" | Set-Content -Encoding ascii "$outputPath.sha256"
    Write-Host "Database backup created: $outputPath"
    Write-Host "Checksum created: $outputPath.sha256"
}
finally {
    Pop-Location
}
