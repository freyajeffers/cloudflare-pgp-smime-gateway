#!/usr/bin/env bash
set -euo pipefail

# Generalized zero-downtime key rotation helper for cloudflare-pgp-smime-gateway.
# Archives current active keys, promotes current keys into *_PREV GitHub Secrets
# (and optional secondary-route *_PREV fields), and uploads renewed keys from
# <dir>/renewed/ to GitHub Actions Secrets.
#
# Usage:
#   ./scripts/rotate-keys.sh \
#     --repo owner/repo \
#     --primary-email me@pgp.example.com \
#     [--dir ./keys] \
#     [--secondary-email user@pgp.second.example --secondary-dest user@second.example --secondary-secret SECOND_SMIME_PRIVATE_KEY_PEM] \
#     [--inbound-mode reencrypt_smime]

REPO=""
KEY_DIR="${KEY_DIR:-${HOME}/pgp-gateway-keys}"
PRIMARY_EMAIL=""
SECONDARY_EMAIL=""
SECONDARY_DEST=""
SECONDARY_SECRET="SECONDARY_SMIME_PRIVATE_KEY_PEM"
INBOUND_MODE="reencrypt_smime"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --dir) KEY_DIR="$2"; shift 2 ;;
    --primary-email) PRIMARY_EMAIL="$2"; shift 2 ;;
    --secondary-email) SECONDARY_EMAIL="$2"; shift 2 ;;
    --secondary-dest) SECONDARY_DEST="$2"; shift 2 ;;
    --secondary-secret) SECONDARY_SECRET="$2"; shift 2 ;;
    --inbound-mode) INBOUND_MODE="$2"; shift 2 ;;
    -h|--help)
      sed -n '3,16p' "$0"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${REPO}" || -z "${PRIMARY_EMAIL}" ]]; then
  echo "Usage: $0 --repo owner/repo --primary-email me@pgp.example.com [--dir DIR] [--secondary-email ... --secondary-dest ...]" >&2
  exit 1
fi

for cmd in gh jq openssl; do
  command -v "${cmd}" >/dev/null 2>&1 || { echo "Missing required command: ${cmd}" >&2; exit 1; }
done
gh auth status >/dev/null 2>&1 || { echo "Run 'gh auth login' first." >&2; exit 1; }

NEW_DIR="${KEY_DIR}/renewed"
[[ -d "${NEW_DIR}" ]] || { echo "Create ${NEW_DIR} and place renewed key/cert files there first." >&2; exit 1; }

sanitize_slug() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9._-]/-/g'
}

check_pair() {
  local label="$1" cert="$2" key="$3"
  local ch kh
  ch="$(openssl x509 -noout -pubkey -in "${cert}" | openssl sha256)"
  kh="$(openssl pkey -pubout -in "${key}" | openssl sha256)"
  [[ "${ch}" == "${kh}" ]] || { echo "ERROR: ${label} cert/key mismatch!" >&2; exit 1; }
  echo "[OK] Verified ${label}"
}

build_fullchain() {
  local cert="$1" chain="$2" out="$3"
  cat "${cert}" > "${out}"
  if [[ -s "${chain}" ]]; then
    printf '\n' >> "${out}"
    cat "${chain}" >> "${out}"
  fi
}

PRIMARY_SLUG="$(sanitize_slug "${PRIMARY_EMAIL}")"
SEC_SLUG=""
[[ -n "${SECONDARY_EMAIL}" ]] && SEC_SLUG="$(sanitize_slug "${SECONDARY_EMAIL}")"

ROTATE_PGP=false
ROTATE_PRIMARY_SMIME=false
ROTATE_SECONDARY_SMIME=false

[[ -s "${NEW_DIR}/pgp-public.asc" && -s "${NEW_DIR}/pgp-private.asc" ]] && ROTATE_PGP=true
[[ -s "${NEW_DIR}/smime-${PRIMARY_SLUG}-cert.pem" && -s "${NEW_DIR}/smime-${PRIMARY_SLUG}-key.pem" ]] && ROTATE_PRIMARY_SMIME=true
if [[ -n "${SEC_SLUG}" && -s "${NEW_DIR}/smime-${SEC_SLUG}-cert.pem" && -s "${NEW_DIR}/smime-${SEC_SLUG}-key.pem" ]]; then
  ROTATE_SECONDARY_SMIME=true
fi

if ! ${ROTATE_PGP} && ! ${ROTATE_PRIMARY_SMIME} && ! ${ROTATE_SECONDARY_SMIME}; then
  echo "No complete renewed keypairs found in ${NEW_DIR}." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

${ROTATE_PRIMARY_SMIME} && check_pair "renewed ${PRIMARY_EMAIL}" \
  "${NEW_DIR}/smime-${PRIMARY_SLUG}-cert.pem" "${NEW_DIR}/smime-${PRIMARY_SLUG}-key.pem"
${ROTATE_SECONDARY_SMIME} && check_pair "renewed ${SECONDARY_EMAIL}" \
  "${NEW_DIR}/smime-${SEC_SLUG}-cert.pem" "${NEW_DIR}/smime-${SEC_SLUG}-key.pem"

ARCHIVE_DIR="${KEY_DIR}/archive-$(date +%Y%m%d-%H%M%S)"
mkdir -p "${ARCHIVE_DIR}" && chmod 700 "${ARCHIVE_DIR}"
cp -p "${KEY_DIR}"/*.{asc,pem,p12} "${ARCHIVE_DIR}/" 2>/dev/null || true
echo "[OK] Archived current keys to ${ARCHIVE_DIR}"

if ${ROTATE_PGP}; then
  [[ -s "${KEY_DIR}/pgp-private.asc" ]] || { echo "Missing current ${KEY_DIR}/pgp-private.asc" >&2; exit 1; }
  read -rsp "Current (old) PGP passphrase (blank if none): " OLD_PGP_PASS < /dev/tty && echo
  read -rsp "Renewed (new) PGP passphrase (blank if none): " NEW_PGP_PASS < /dev/tty && echo

  gh secret set PGP_PRIVATE_KEY_PREV --repo "${REPO}" < "${KEY_DIR}/pgp-private.asc"
  [[ -n "${OLD_PGP_PASS}" ]] && printf '%s' "${OLD_PGP_PASS}" | gh secret set PGP_PRIVATE_KEY_PREV_PASSPHRASE --repo "${REPO}"
  unset OLD_PGP_PASS

  gh secret set PGP_PUBLIC_KEY --repo "${REPO}" < "${NEW_DIR}/pgp-public.asc"
  gh secret set PGP_PRIVATE_KEY --repo "${REPO}" < "${NEW_DIR}/pgp-private.asc"
  [[ -n "${NEW_PGP_PASS}" ]] && printf '%s' "${NEW_PGP_PASS}" | gh secret set PGP_PRIVATE_KEY_PASSPHRASE --repo "${REPO}"
  unset NEW_PGP_PASS

  cp "${NEW_DIR}/pgp-public.asc" "${KEY_DIR}/pgp-public.asc"
  cp "${NEW_DIR}/pgp-private.asc" "${KEY_DIR}/pgp-private.asc"
  chmod 600 "${KEY_DIR}/pgp-private.asc"
  echo "[ROTATED] OpenPGP primary + _PREV secrets updated"
fi

if ${ROTATE_PRIMARY_SMIME}; then
  build_fullchain "${KEY_DIR}/smime-${PRIMARY_SLUG}-cert.pem" "${KEY_DIR}/smime-${PRIMARY_SLUG}-chain.pem" "${TMP_DIR}/primary-prev.pem"
  build_fullchain "${NEW_DIR}/smime-${PRIMARY_SLUG}-cert.pem" "${NEW_DIR}/smime-${PRIMARY_SLUG}-chain.pem" "${TMP_DIR}/primary-new.pem"

  gh secret set SMIME_CERT_PEM_PREV --repo "${REPO}" < "${TMP_DIR}/primary-prev.pem"
  gh secret set SMIME_PRIVATE_KEY_PEM_PREV --repo "${REPO}" < "${KEY_DIR}/smime-${PRIMARY_SLUG}-key.pem"
  gh secret set SMIME_CERT_PEM --repo "${REPO}" < "${TMP_DIR}/primary-new.pem"
  gh secret set SMIME_PRIVATE_KEY_PEM --repo "${REPO}" < "${NEW_DIR}/smime-${PRIMARY_SLUG}-key.pem"

  cp "${NEW_DIR}/smime-${PRIMARY_SLUG}-cert.pem" "${KEY_DIR}/smime-${PRIMARY_SLUG}-cert.pem"
  cp "${NEW_DIR}/smime-${PRIMARY_SLUG}-key.pem" "${KEY_DIR}/smime-${PRIMARY_SLUG}-key.pem"
  [[ -s "${NEW_DIR}/smime-${PRIMARY_SLUG}-chain.pem" ]] && cp "${NEW_DIR}/smime-${PRIMARY_SLUG}-chain.pem" "${KEY_DIR}/smime-${PRIMARY_SLUG}-chain.pem"
  chmod 600 "${KEY_DIR}/smime-${PRIMARY_SLUG}-key.pem"
  echo "[ROTATED] Primary S/MIME (${PRIMARY_EMAIL}) + _PREV secrets updated"
fi

if ${ROTATE_SECONDARY_SMIME}; then
  [[ -n "${SECONDARY_DEST}" ]] || { echo "--secondary-dest is required for secondary S/MIME rotation" >&2; exit 1; }
  PREV_SECRET="${SECONDARY_SECRET}_PREV"
  build_fullchain "${KEY_DIR}/smime-${SEC_SLUG}-cert.pem" "${KEY_DIR}/smime-${SEC_SLUG}-chain.pem" "${TMP_DIR}/sec-prev.pem"
  build_fullchain "${NEW_DIR}/smime-${SEC_SLUG}-cert.pem" "${NEW_DIR}/smime-${SEC_SLUG}-chain.pem" "${TMP_DIR}/sec-new.pem"

  jq -n \
    --arg new_name "${SECONDARY_SECRET}" \
    --arg prev_name "${PREV_SECRET}" \
    --rawfile new_key "${NEW_DIR}/smime-${SEC_SLUG}-key.pem" \
    --rawfile prev_key "${KEY_DIR}/smime-${SEC_SLUG}-key.pem" \
    '{($new_name): $new_key, ($prev_name): $prev_key}' \
    | gh secret set EXTRA_SECRETS_JSON --repo "${REPO}"

  jq -n \
    --arg route_key "route:${SECONDARY_EMAIL}" \
    --arg sender_key "sender:${SECONDARY_DEST}" \
    --arg dest "${SECONDARY_DEST}" \
    --arg relay_from "${SECONDARY_EMAIL}" \
    --arg mode "${INBOUND_MODE}" \
    --arg new_name "${SECONDARY_SECRET}" \
    --arg prev_name "${PREV_SECRET}" \
    --rawfile new_cert "${TMP_DIR}/sec-new.pem" \
    --rawfile prev_cert "${TMP_DIR}/sec-prev.pem" \
    '{
      ($route_key): {
        destination: $dest,
        relayFrom: $relay_from,
        inboundMode: $mode,
        smimeCertPem: $new_cert,
        smimePrivateKeySecret: $new_name,
        smimeCertPemPrev: $prev_cert,
        smimePrivateKeyPrevSecret: $prev_name
      },
      ($sender_key): $route_key
    }' | gh secret set KV_BOOTSTRAP_JSON --repo "${REPO}"

  cp "${NEW_DIR}/smime-${SEC_SLUG}-cert.pem" "${KEY_DIR}/smime-${SEC_SLUG}-cert.pem"
  cp "${NEW_DIR}/smime-${SEC_SLUG}-key.pem" "${KEY_DIR}/smime-${SEC_SLUG}-key.pem"
  [[ -s "${NEW_DIR}/smime-${SEC_SLUG}-chain.pem" ]] && cp "${NEW_DIR}/smime-${SEC_SLUG}-chain.pem" "${KEY_DIR}/smime-${SEC_SLUG}-chain.pem"
  chmod 600 "${KEY_DIR}/smime-${SEC_SLUG}-key.pem"
  echo "[ROTATED] Secondary S/MIME (${SECONDARY_EMAIL}) + _PREV route/secret updated"
fi
