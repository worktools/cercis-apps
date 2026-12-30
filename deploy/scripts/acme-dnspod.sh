#!/usr/bin/env bash
set -euo pipefail

APPS_DOMAIN="${1:?Usage: acme-dnspod.sh <apps.example.com> <cert-dir>}"
CERT_DIR="${2:-/etc/cercis/tls}"

: "${DP_Id:?DP_Id environment variable is required}"
: "${DP_Key:?DP_Key environment variable is required}"

mkdir -p "$CERT_DIR"

"$HOME/.acme.sh/acme.sh" --issue --dns dns_dp \
  -d "$APPS_DOMAIN" \
  -d "*.$APPS_DOMAIN"

"$HOME/.acme.sh/acme.sh" --install-cert -d "$APPS_DOMAIN" \
  --key-file "$CERT_DIR/privkey.pem" \
  --fullchain-file "$CERT_DIR/fullchain.pem" \
  --reloadcmd "systemctl reload caddy || true"
