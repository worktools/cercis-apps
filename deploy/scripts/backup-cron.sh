#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:-/data/cercis}"
BACKUP_ROOT="${2:-/data/cercis-backups}"
HOURLY_DIR="$BACKUP_ROOT/hourly"
DAILY_DIR="$BACKUP_ROOT/daily"

mkdir -p "$HOURLY_DIR" "$DAILY_DIR"

STAMP_HOUR="$(date -u +%Y%m%d-%H)"
STAMP_DAY="$(date -u +%Y%m%d)"

ARCHIVE_HOUR="$HOURLY_DIR/cercis-${STAMP_HOUR}.tar.zst"
tar --zstd -cf "$ARCHIVE_HOUR" -C "$DATA_DIR" meta unionid-dbs

# Keep one daily snapshot per UTC day, retain at most 3 daily snapshots & 72 hourly snapshots.
if [ ! -f "$DAILY_DIR/cercis-${STAMP_DAY}.tar.zst" ]; then
  cp "$ARCHIVE_HOUR" "$DAILY_DIR/cercis-${STAMP_DAY}.tar.zst"
fi

ls -1t "$HOURLY_DIR"/cercis-*.tar.zst 2>/dev/null | tail -n +73 | xargs -r rm -f
ls -1t "$DAILY_DIR"/cercis-*.tar.zst 2>/dev/null | tail -n +4 | xargs -r rm -f
