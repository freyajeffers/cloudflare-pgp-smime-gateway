#!/usr/bin/env bash
set -euo pipefail

SUBDOMAIN="${1:-pgp.example.com}"
APEX="${2:-example.com}"
WKD_LOCAL="${3:-me}"

# SHA-1 Z-Base-32 hash of "me" is "4f397111..." -> computed dynamically with python3
WKD_HASH="$(python3 - "$WKD_LOCAL" << 'PYEOF'
import hashlib, sys
ALPH = "ybndrfg8ejkmcpqxot1uwisza345h769"
b = hashlib.sha1(sys.argv[1].lower().encode()).digest()
buf, bits, out = 0, 0, []
for x in b:
    buf = (buf << 8) | x
    bits += 8
    while bits >= 5:
        bits -= 5
        out.append(ALPH[(buf >> bits) & 0x1f])
if bits:
    out.append(ALPH[(buf << (5 - bits)) & 0x1f])
print("".join(out))
PYEOF
)"

echo "=== Verifying DNS & WKD for ${SUBDOMAIN} (Apex: ${APEX}) ==="

check_dns() {
  local label="$1"
  local rtype="$2"
  local host="$3"
  local res
  res="$({ dig +short "$rtype" "$host" @1.1.1.1 || true; } | tr '\n' ' ')"
  if [[ -n "$res" ]]; then
    printf "  [OK]   %-34s %-5s %s -> %s\n" "$label" "$rtype" "$host" "$res"
  else
    printf "  [MISS] %-34s %-5s %s\n" "$label" "$rtype" "$host"
  fi
}

echo ""
echo "1) Apex iCloud Mail sanity check (should remain untouched):"
check_dns "Apex MX (iCloud)"          MX  "$APEX"
check_dns "Apex SPF (iCloud)"         TXT "$APEX"
check_dns "Apex DMARC"                TXT "_dmarc.${APEX}"

echo ""
echo "2) Cloudflare Email Routing on ${SUBDOMAIN}:"
check_dns "Subdomain MX (Cloudflare)" MX  "$SUBDOMAIN"
check_dns "Subdomain SPF"             TXT "$SUBDOMAIN"
check_dns "Cloudflare DKIM"           TXT "cf2024-1._domainkey.${SUBDOMAIN}"

echo ""
echo "3) Resend Outbound Sending Records on ${SUBDOMAIN}:"
check_dns "Resend DKIM"               TXT "resend._domainkey.${SUBDOMAIN}"
check_dns "Resend Return-Path MX"     MX  "send.${SUBDOMAIN}"
check_dns "Resend Return-Path SPF"    TXT "send.${SUBDOMAIN}"
check_dns "Subdomain DMARC (opt)"     TXT "_dmarc.${SUBDOMAIN}"

echo ""
echo "4) WKD Endpoints for ${WKD_LOCAL}@${SUBDOMAIN} (hash: ${WKD_HASH}):"
for url in \
  "https://openpgpkey.${SUBDOMAIN}/.well-known/openpgpkey/${SUBDOMAIN}/policy" \
  "https://openpgpkey.${SUBDOMAIN}/.well-known/openpgpkey/${SUBDOMAIN}/hu/${WKD_HASH}?l=${WKD_LOCAL}" \
  "https://${SUBDOMAIN}/.well-known/openpgpkey/policy" \
  "https://${SUBDOMAIN}/.well-known/openpgpkey/hu/${WKD_HASH}?l=${WKD_LOCAL}"; do
  code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 "$url" 2>/dev/null || true)"
  if [[ -z "$code" || "$code" == "000" ]]; then
    code="ERR"
  fi
  printf "  [%s] %s\n" "$code" "$url"
done

echo ""
echo "5) Worker Health Check:"
curl -sS --max-time 8 "https://${SUBDOMAIN}/health" || echo "  [MISS] https://${SUBDOMAIN}/health unreachable"
echo ""
