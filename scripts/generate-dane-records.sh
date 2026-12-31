#!/usr/bin/env bash
set -euo pipefail

# Generates exact RFC 8162 DANE SMIMEA (TYPE53) and RFC 7929 DANE OPENPGPKEY (TYPE61)
# DNS records (BIND format + Cloudflare DNS API payloads) for pgp.example.com.
#
# Prerequisites:
#   - DNSSEC MUST be enabled on example.com in Cloudflare DNS > Settings > DNSSEC.
#
# Usage:
#   ./scripts/generate-dane-records.sh <email> [pgp-key-fingerprint] [smime-leaf-cert.pem]
# Example:
#   ./scripts/generate-dane-records.sh me@pgp.example.com 0123456789ABCDEF... smime-leaf.pem

EMAIL="${1:-me@pgp.example.com}"
PGP_FPR="${2:-}"
SMIME_CERT_PEM="${3:-}"

if [[ "$EMAIL" != *@* ]]; then
  echo "Error: invalid email address '${EMAIL}' (expected local@domain)" >&2
  exit 1
fi

LOCAL_PART="$(echo "${EMAIL%@*}" | tr '[:upper:]' '[:lower:]')"
DOMAIN="$(echo "${EMAIL#*@}" | tr '[:upper:]' '[:lower:]')"
if [[ -z "$LOCAL_PART" || -z "$DOMAIN" ]]; then
  echo "Error: invalid email address '${EMAIL}' (empty local-part or domain)" >&2
  exit 1
fi

HASH_HEX="$(python3 - "$LOCAL_PART" << 'PYEOF'
import hashlib, sys
print(hashlib.sha256(sys.argv[1].encode("utf-8")).digest()[:28].hex())
PYEOF
)"

OPENPGPKEY_OWNER="${HASH_HEX}._openpgpkey.${DOMAIN}"
SMIMEA_OWNER="${HASH_HEX}._smimecert.${DOMAIN}"

echo "=== DANE Owner Names for ${EMAIL} ==="
echo "  OPENPGPKEY (RFC 7929, TYPE61): ${OPENPGPKEY_OWNER}"
echo "  SMIMEA     (RFC 8162, TYPE53): ${SMIMEA_OWNER}"
echo ""

if [[ -n "$PGP_FPR" ]]; then
  echo "=== 1. DANE OPENPGPKEY (RFC 7929) ==="
  PGP_B64="$(gpg --export-options export-minimal --export "$PGP_FPR" | base64 | tr -d '\n')"
  echo "BIND Zone Line:"
  echo "${OPENPGPKEY_OWNER}. 3600 IN OPENPGPKEY ${PGP_B64}"
  echo ""
  echo "Cloudflare API Command (set CF_ZONE_ID and CF_API_TOKEN first):"
  cat <<EOF
curl -sS -X POST "https://api.cloudflare.com/client/v4/zones/\${CF_ZONE_ID}/dns_records" \\
  -H "Authorization: Bearer \${CF_API_TOKEN}" \\
  -H "Content-Type: application/json" \\
  --data '{"type":"OPENPGPKEY","name":"${OPENPGPKEY_OWNER}","content":"${PGP_B64}","ttl":3600}'
EOF
  echo ""
fi

if [[ -n "$SMIME_CERT_PEM" ]]; then
  echo "=== 2. DANE SMIMEA (RFC 8162, usage=3 DANE-EE, selector=0 Full Cert, matching_type=0 Full DER) ==="
  CERT_HEX="$(openssl x509 -in "$SMIME_CERT_PEM" -outform DER | python3 -c 'import sys; print(sys.stdin.buffer.read().hex())')"
  echo "BIND Zone Line:"
  echo "${SMIMEA_OWNER}. 3600 IN SMIMEA 3 0 0 ${CERT_HEX}"
  echo ""
  echo "Cloudflare API Command (set CF_ZONE_ID and CF_API_TOKEN first):"
  cat <<EOF
curl -sS -X POST "https://api.cloudflare.com/client/v4/zones/\${CF_ZONE_ID}/dns_records" \\
  -H "Authorization: Bearer \${CF_API_TOKEN}" \\
  -H "Content-Type: application/json" \\
  --data '{"type":"SMIMEA","name":"${SMIMEA_OWNER}","ttl":3600,"data":{"usage":3,"selector":0,"matching_type":0,"certificate":"${CERT_HEX}"}}'
EOF
  echo ""
fi
