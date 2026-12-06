#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

backup_dir="${BACKUP_DIR:-$ROOT_DIR/backups}"
require_encryption="${REQUIRE_ENCRYPTION:-1}"
recipient="${BACKUP_ENCRYPTION_RECIPIENT:-}"

if [[ "$require_encryption" == "1" && -z "$recipient" ]]; then
  echo "Set BACKUP_ENCRYPTION_RECIPIENT to a trusted GPG public-key recipient." >&2
  echo "For local development only, set REQUIRE_ENCRYPTION=0." >&2
  exit 1
fi
if [[ -n "$recipient" ]] && ! command -v gpg >/dev/null 2>&1; then
  echo "gpg is required when BACKUP_ENCRYPTION_RECIPIENT is set." >&2
  exit 1
fi

container_id="$(docker compose ps -q database)"
if [[ -z "$container_id" ]]; then
  echo "The database container is not running. Start it with: docker compose up -d database" >&2
  exit 1
fi

mkdir -p "$backup_dir"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
base="$backup_dir/microservices-$timestamp.dump"
temporary="$backup_dir/.microservices-$timestamp.dump.tmp"
output=""
success=0
cleanup() {
  rm -f "$temporary"
  if [[ "$success" != "1" && -n "$output" ]]; then
    rm -f "$output" "$output.sha256"
  fi
}
trap cleanup EXIT

docker compose exec -T database pg_dump -U microservices -d microservices -Fc > "$temporary"
if [[ ! -s "$temporary" ]]; then
  echo "pg_dump produced an empty backup." >&2
  exit 1
fi

if [[ -n "$recipient" ]]; then
  output="$base.gpg"
  gpg --batch --yes --encrypt --recipient "$recipient" --output "$output" "$temporary"
else
  output="$base"
  mv "$temporary" "$output"
fi

(cd "$(dirname "$output")" && sha256sum "$(basename "$output")" > "$(basename "$output").sha256")
echo "Database backup created: $output"
echo "Checksum created: $output.sha256"
success=1
