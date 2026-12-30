#!/usr/bin/env bash
set -euo pipefail

IMG_PATH="${1:-/data/cercis-xfs.img}"
MOUNT_DIR="${2:-/data/cercis}"
SIZE="${3:-20G}"

mkdir -p "$(dirname "$IMG_PATH")" "$MOUNT_DIR"

if [ ! -f "$IMG_PATH" ]; then
  truncate -s "$SIZE" "$IMG_PATH"
  mkfs.xfs -m reflink=1 -f "$IMG_PATH"
fi

if ! mountpoint -q "$MOUNT_DIR"; then
  mount -o loop "$IMG_PATH" "$MOUNT_DIR"
fi

mkdir -p "$MOUNT_DIR/unionid-dbs" "$MOUNT_DIR/blobs" "$MOUNT_DIR/cwasm" "$MOUNT_DIR/meta"
echo "XFS reflink=1 volume mounted at $MOUNT_DIR"
xfs_info "$MOUNT_DIR" | grep reflink
