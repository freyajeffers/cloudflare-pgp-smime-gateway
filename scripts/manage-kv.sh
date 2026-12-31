#!/usr/bin/env bash
set -euo pipefail

# CLI helper for inspecting and managing active r+<token>@ mappings, pinned OpenPGP keys,
# S/MIME certificates, and WKD/Autocrypt caches in Cloudflare KV (PGP_ROUTING_KV).
#
# Usage:
#   ./scripts/manage-kv.sh list [prefix]               # e.g. reply:, key:, smime-cert:, wkd:, autocrypt:, route:
#   ./scripts/manage-kv.sh inspect <kv-key>            # e.g. reply:8f3a2c1b9e
#   ./scripts/manage-kv.sh pin-pgp <email> <key.asc>   # Pin an armored OpenPGP public key
#   ./scripts/manage-kv.sh pin-smime <email> <cert.pem># Pin an X.509 S/MIME certificate PEM
#   ./scripts/manage-kv.sh delete <kv-key>             # Delete any KV entry
#
# Requires: wrangler authenticated (`npx wrangler login`) and PGP_ROUTING_KV bound in wrangler.jsonc.

BINDING="${KV_BINDING:-PGP_ROUTING_KV}"
CMD="${1:-help}"

case "$CMD" in
  list)
    PREFIX="${2:-}"
    if [[ -n "$PREFIX" ]]; then
      npx wrangler kv key list --binding="$BINDING" --prefix="$PREFIX" --remote
    else
      npx wrangler kv key list --binding="$BINDING" --remote
    fi
    ;;
  inspect)
    KEY="${2:?Usage: $0 inspect <kv-key>}"
    npx wrangler kv key get "$KEY" --binding="$BINDING" --remote
    echo ""
    ;;
  pin-pgp)
    EMAIL="$(echo "${2:?Usage: $0 pin-pgp <email> <public-key.asc>}" | tr '[:upper:]' '[:lower:]')"
    FILE="${3:?Usage: $0 pin-pgp <email> <public-key.asc>}"
    if [[ ! -f "$FILE" ]]; then
      echo "Error: file not found: ${FILE}" >&2
      exit 1
    fi
    npx wrangler kv key put "key:${EMAIL}" --path="$FILE" --binding="$BINDING" --remote
    echo "Pinned OpenPGP public key for ${EMAIL} at key:${EMAIL}"
    ;;
  pin-smime)
    EMAIL="$(echo "${2:?Usage: $0 pin-smime <email> <cert.pem>}" | tr '[:upper:]' '[:lower:]')"
    FILE="${3:?Usage: $0 pin-smime <email> <cert.pem>}"
    if [[ ! -f "$FILE" ]]; then
      echo "Error: file not found: ${FILE}" >&2
      exit 1
    fi
    npx wrangler kv key put "smime-cert:${EMAIL}" --path="$FILE" --binding="$BINDING" --remote
    echo "Pinned S/MIME certificate for ${EMAIL} at smime-cert:${EMAIL}"
    ;;
  delete)
    KEY="${2:?Usage: $0 delete <kv-key>}"
    npx wrangler kv key delete "$KEY" --binding="$BINDING" --remote
    echo "Deleted ${KEY} from ${BINDING}"
    ;;
  *)
    cat <<EOF
PGP_ROUTING_KV Management CLI

Commands:
  $0 list [prefix]                List keys (optional prefix: reply:, key:, smime-cert:, wkd:, autocrypt:, route:)
  $0 inspect <kv-key>             Print the stored value for a specific key
  $0 pin-pgp <email> <key.asc>    Pin an armored OpenPGP public key at key:<email>
  $0 pin-smime <email> <cert.pem> Pin an X.509 S/MIME certificate PEM at smime-cert:<email>
  $0 delete <kv-key>              Remove a mapping, pinned key, or cached entry
EOF
    ;;
esac
