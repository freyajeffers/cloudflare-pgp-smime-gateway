#!/usr/bin/env bash
set -euo pipefail

# Generalized GitHub Actions Secret uploader for cloudflare-pgp-smime-gateway.
# Verifies S/MIME cert/key pairs, prompts silently for CLOUDFLARE_API_TOKEN and
# PGP_PRIVATE_KEY_PASSPHRASE, and uploads core secrets plus optional secondary
# route secrets (EXTRA_SECRETS_JSON + KV_BOOTSTRAP_JSON) to GitHub Actions.
#
# Usage:
#   ./scripts/upload-github-secrets.sh \
#     --repo owner/repo \
#     --dir ./keys \
#     --primary-email me@pgp.example.com \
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

sanitize_slug() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9._-]/-/g'
}

check_pair() {
  local label="$1" cert="$2" key="$3"
  local ch kh
  ch="$(openssl x509 -noout -pubkey -in "${cert}" | openssl sha256)"
  kh="$(openssl pkey -pubout -in "${key}" | openssl sha256)"
  [[ "${ch}" == "${kh}" ]] || { echo "ERROR: ${label} cert does NOT match its private key!" >&2; exit 1; }
  echo "[OK] ${label} cert/key pair verified"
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
PRIMARY_CERT="${KEY_DIR}/smime-${PRIMARY_SLUG}-cert.pem"
PRIMARY_CHAIN="${KEY_DIR}/smime-${PRIMARY_SLUG}-chain.pem"
PRIMARY_KEY="${KEY_DIR}/smime-${PRIMARY_SLUG}-key.pem"

for f in "${KEY_DIR}/pgp-public.asc" "${KEY_DIR}/pgp-private.asc" "${PRIMARY_CERT}" "${PRIMARY_KEY}"; do
  [[ -s "${f}" ]] || { echo "Missing or empty required file: ${f}" >&2; exit 1; }
done

check_pair "${PRIMARY_EMAIL}" "${PRIMARY_CERT}" "${PRIMARY_KEY}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
build_fullchain "${PRIMARY_CERT}" "${PRIMARY_CHAIN}" "${TMP_DIR}/primary-fullchain.pem"

if [[ -n "${SECONDARY_EMAIL}" ]]; then
  [[ -n "${SECONDARY_DEST}" ]] || { echo "--secondary-dest is required with --secondary-email" >&2; exit 1; }
  SEC_SLUG="$(sanitize_slug "${SECONDARY_EMAIL}")"
  SEC_CERT="${KEY_DIR}/smime-${SEC_SLUG}-cert.pem"
  SEC_CHAIN="${KEY_DIR}/smime-${SEC_SLUG}-chain.pem"
  SEC_KEY="${KEY_DIR}/smime-${SEC_SLUG}-key.pem"
  for f in "${SEC_CERT}" "${SEC_KEY}"; do
    [[ -s "${f}" ]] || { echo "Missing or empty secondary file: ${f}" >&2; exit 1; }
  done
  check_pair "${SECONDARY_EMAIL}" "${SEC_CERT}" "${SEC_KEY}"
  build_fullchain "${SEC_CERT}" "${SEC_CHAIN}" "${TMP_DIR}/secondary-fullchain.pem"
fi

read -rsp "Paste CLOUDFLARE_API_TOKEN (leave blank to skip): " CF_TOKEN < /dev/tty && echo
read -rsp "Enter PGP_PRIVATE_KEY_PASSPHRASE (leave blank if none): " PGP_PASS < /dev/tty && echo

if [[ -n "${CF_TOKEN}" ]]; then
  printf '%s' "${CF_TOKEN}" | gh secret set CLOUDFLARE_API_TOKEN --repo "${REPO}"
fi
unset CF_TOKEN

gh secret set PGP_PUBLIC_KEY --repo "${REPO}" < "${KEY_DIR}/pgp-public.asc"
gh secret set PGP_PRIVATE_KEY --repo "${REPO}" < "${KEY_DIR}/pgp-private.asc"

if [[ -n "${PGP_PASS}" ]]; then
  printf '%s' "${PGP_PASS}" | gh secret set PGP_PRIVATE_KEY_PASSPHRASE --repo "${REPO}"
fi
unset PGP_PASS

gh secret set SMIME_CERT_PEM --repo "${REPO}" < "${TMP_DIR}/primary-fullchain.pem"
gh secret set SMIME_PRIVATE_KEY_PEM --repo "${REPO}" < "${PRIMARY_KEY}"

if [[ -n "${SECONDARY_EMAIL}" ]]; then
  jq -n --arg sec_name "${SECONDARY_SECRET}" --rawfile key "${SEC_KEY}" \
    '{($sec_name): $key}' \
    | gh secret set EXTRA_SECRETS_JSON --repo "${REPO}"

  jq -n \
    --arg route_key "route:${SECONDARY_EMAIL}" \
    --arg sender_key "sender:${SECONDARY_DEST}" \
    --arg dest "${SECONDARY_DEST}" \
    --arg relay_from "${SECONDARY_EMAIL}" \
    --arg mode "${INBOUND_MODE}" \
    --arg sec_name "${SECONDARY_SECRET}" \
    --rawfile cert "${TMP_DIR}/secondary-fullchain.pem" \
    '{
      ($route_key): {
        destination: $dest,
        relayFrom: $relay_from,
        inboundMode: $mode,
        smimeCertPem: $cert,
        smimePrivateKeySecret: $sec_name
      },
      ($sender_key): $route_key
    }' | gh secret set KV_BOOTSTRAP_JSON --repo "${REPO}"
fi

echo ""
echo "=== Configured secrets on ${REPO} ==="
gh secret list --repo "${REPO}"
