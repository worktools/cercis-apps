#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:-/data/cercis}"
BACKUP_ROOT="${2:-/data/cercis-backups}"
DAILY_DIR="$BACKUP_ROOT/daily"

mkdir -p "$DAILY_DIR"

STAMP_DAY="$(date -u +%Y%m%d)"
TMP_ARCHIVE="$DAILY_DIR/.cercis-${STAMP_DAY}.tar.gz.tmp"
FINAL_ARCHIVE="$DAILY_DIR/cercis-${STAMP_DAY}.tar.gz"

tar --exclude='lost+found' -czf "$TMP_ARCHIVE" -C "$DATA_DIR" .
mv -f "$TMP_ARCHIVE" "$FINAL_ARCHIVE"

# Keep 1 daily snapshot per UTC day, retain at most 3 daily snapshots.
ls -1t "$DAILY_DIR"/cercis-*.tar.gz 2>/dev/null | tail -n +4 | xargs -r rm -f
