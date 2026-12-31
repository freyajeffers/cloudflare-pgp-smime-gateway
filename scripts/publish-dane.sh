#!/usr/bin/env bash
set -euo pipefail

# Generalized Cloudflare DANE OPENPGPKEY (RFC 7929) & SMIMEA (RFC 8162) publisher.
# Checks DNSSEC on the target Cloudflare zone, idempotently upserts OPENPGPKEY and
# SMIMEA (3 0 0) records via the Cloudflare v4 DNS API, and verifies them via DoH.
#
# Usage:
#   ./scripts/publish-dane.sh \
#     --zone-id <cloudflare-zone-id> \
#     --email me@pgp.example.com \
#     --pgp-pub ./keys/pgp-public.asc \
#     [--smime-cert ./keys/smime-cert.pem]

ZONE_ID=""
EMAIL=""
PGP_PUB=""
SMIME_CERT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zone-id) ZONE_ID="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --pgp-pub) PGP_PUB="$2"; shift 2 ;;
    --smime-cert) SMIME_CERT="$2"; shift 2 ;;
    -h|--help)
      sed -n '3,14p' "$0"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${ZONE_ID}" || -z "${EMAIL}" || ( -z "${PGP_PUB}" && -z "${SMIME_CERT}" ) ]]; then
  echo "Usage: $0 --zone-id ZONE_ID --email user@pgp.example.com [--pgp-pub pgp-public.asc] [--smime-cert leaf.pem]" >&2
  exit 1
fi

for cmd in curl jq openssl python3 gpg; do
  command -v "${cmd}" >/dev/null 2>&1 || { echo "Missing required command: ${cmd}" >&2; exit 1; }
done

if [[ -z "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  read -rsp "Paste CLOUDFLARE_API_TOKEN (needs Zone DNS:Edit): " CLOUDFLARE_API_TOKEN < /dev/tty && echo
fi
[[ -n "${CLOUDFLARE_API_TOKEN}" ]] || { echo "CLOUDFLARE_API_TOKEN cannot be empty." >&2; exit 1; }

LOCAL_PART="$(echo "${EMAIL%@*}" | tr '[:upper:]' '[:lower:]')"
DOMAIN="$(echo "${EMAIL#*@}" | tr '[:upper:]' '[:lower:]')"
HASH_HEX="$(python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode("utf-8")).digest()[:28].hex())' "${LOCAL_PART}")"

DNSSEC_STATUS="$(curl -fsS -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dnssec" | jq -r '.result.status // "unknown"')"
echo "[DNSSEC] zone=${ZONE_ID}: ${DNSSEC_STATUS}"
if [[ "${DNSSEC_STATUS}" != "active" ]]; then
  echo "  WARNING: Enable DNSSEC in Cloudflare DNS > Settings so DANE_REQUIRE_DNSSEC=true validates AD=true."
fi

upsert_dns() {
  local rec_type="$1" rec_name="$2" payload="$3"
  local existing_id resp ok action
  existing_id="$(curl -fsS -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
    "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records?type=${rec_type}&name=${rec_name}" \
    | jq -r '.result[0].id // empty')"

  if [[ -n "${existing_id}" ]]; then
    resp="$(curl -fsS -X PUT \
      "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records/${existing_id}" \
      -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
      -H "Content-Type: application/json" \
      --data "${payload}")"
    action="UPDATED"
  else
    resp="$(curl -fsS -X POST \
      "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records" \
      -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
      -H "Content-Type: application/json" \
      --data "${payload}")"
    action="CREATED"
  fi

  ok="$(echo "${resp}" | jq -r '.success')"
  if [[ "${ok}" != "true" ]]; then
    echo "ERROR publishing ${rec_type} ${rec_name}: ${resp}" >&2
    exit 1
  fi
  echo "[${action}] ${rec_type} ${rec_name}"

  local doh
  doh="$(curl -fsS -H "accept: application/dns-json" \
    "https://cloudflare-dns.com/dns-query?name=${rec_name}&type=${rec_type}")"
  echo "  DoH -> Status=$(echo "${doh}" | jq -r '.Status') AD=$(echo "${doh}" | jq -r '.AD') Answers=$(echo "${doh}" | jq -r '(.Answer // []) | length')"
}

if [[ -n "${PGP_PUB}" ]]; then
  [[ -s "${PGP_PUB}" ]] || { echo "Missing or empty file: ${PGP_PUB}" >&2; exit 1; }
  FPR="$(gpg --list-keys --with-colons "${EMAIL}" 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}' || true)"
  if [[ -n "${FPR}" ]]; then
    PGP_B64="$(gpg --export-options export-minimal --export "${FPR}" | base64 | tr -d '\n')"
  else
    PGP_B64="$(gpg --dearmor < "${PGP_PUB}" | base64 | tr -d '\n')"
  fi
  OPENPGP_OWNER="${HASH_HEX}._openpgpkey.${DOMAIN}"
  OPENPGP_PAYLOAD="$(jq -nc --arg name "${OPENPGP_OWNER}" --arg content "${PGP_B64}" \
    '{type:"OPENPGPKEY", name:$name, content:$content, ttl:3600}')"
  upsert_dns "OPENPGPKEY" "${OPENPGP_OWNER}" "${OPENPGP_PAYLOAD}"
fi

if [[ -n "${SMIME_CERT}" ]]; then
  [[ -s "${SMIME_CERT}" ]] || { echo "Missing or empty file: ${SMIME_CERT}" >&2; exit 1; }
  CERT_HEX="$(openssl x509 -in "${SMIME_CERT}" -outform DER | python3 -c 'import sys; print(sys.stdin.buffer.read().hex())')"
  SMIMEA_OWNER="${HASH_HEX}._smimecert.${DOMAIN}"
  SMIMEA_PAYLOAD="$(jq -nc --arg name "${SMIMEA_OWNER}" --arg cert "${CERT_HEX}" \
    '{type:"SMIMEA", name:$name, ttl:3600, data:{usage:3, selector:0, matching_type:0, certificate:$cert}}')"
  upsert_dns "SMIMEA" "${SMIMEA_OWNER}" "${SMIMEA_PAYLOAD}"
fi
