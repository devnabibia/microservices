#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if [[ $# -ne 1 ]]; then
  echo "Usage: CONFIRM_RESTORE=YES bash scripts/restore-db.sh <backup-file>" >&2
  exit 2
fi
if [[ "${CONFIRM_RESTORE:-}" != "YES" ]]; then
  echo "Restore replaces database objects. Set CONFIRM_RESTORE=YES to continue." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
backup_file="$(realpath "$1")"
if [[ ! -f "$backup_file" ]]; then
  echo "Backup file not found: $backup_file" >&2
  exit 1
fi

checksum_file="$backup_file.sha256"
if [[ -f "$checksum_file" ]]; then
  (cd "$(dirname "$backup_file")" && sha256sum -c "$(basename "$checksum_file")")
else
  echo "Warning: no checksum sidecar found; integrity cannot be verified." >&2
fi

container_id="$(docker compose ps -q database)"
if [[ -z "$container_id" ]]; then
  echo "The database container is not running. Start it with: docker compose up -d database" >&2
  exit 1
fi

temporary="$(mktemp)"
trap 'rm -f "$temporary"' EXIT
if [[ "$backup_file" == *.gpg ]]; then
  gpg --batch --decrypt --output "$temporary" "$backup_file"
else
  cp "$backup_file" "$temporary"
fi
if [[ ! -s "$temporary" ]]; then
  echo "Decrypted backup is empty." >&2
  exit 1
fi

echo "Stopping application services before restore..."
docker compose stop auth-service user-service
echo "Restoring PostgreSQL database..."
docker compose exec -T database pg_restore --clean --if-exists --no-owner --no-privileges --exit-on-error --single-transaction -U microservices -d microservices - < "$temporary"
echo "Starting application services..."
docker compose start auth-service user-service
echo "Database restore completed."
