#!/usr/bin/env bash
set -euo pipefail

APPS_DOMAIN="${1:?Usage: acme-dnspod.sh <apps.example.com> [console.example.com] [cert-dir]}"
CONSOLE_DOMAIN="${2:-cercis.topix.im}"
CERT_DIR="${3:-/etc/cercis/tls}"

: "${DP_Id:?DP_Id environment variable is required}"
: "${DP_Key:?DP_Key environment variable is required}"

mkdir -p "$CERT_DIR"

"$HOME/.acme.sh/acme.sh" --issue --dns dns_dp \
  -d "$CONSOLE_DOMAIN" \
  -d "$APPS_DOMAIN" \
  -d "*.$APPS_DOMAIN"

"$HOME/.acme.sh/acme.sh" --install-cert -d "$CONSOLE_DOMAIN" \
  --key-file "$CERT_DIR/privkey.pem" \
  --fullchain-file "$CERT_DIR/fullchain.pem" \
  --reloadcmd "systemctl reload caddy || true"
