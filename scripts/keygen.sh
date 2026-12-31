#!/usr/bin/env bash
set -euo pipefail

# Generalized on-device key generator for cloudflare-pgp-smime-gateway.
# Generates:
#   1. An Ed25519/Cv25519 OpenPGP keypair covering one or more relay email addresses.
#      With --tpm, creates a Certify-only [C] master key + dedicated [S] and [E] subkeys,
#      exports only subkeys for the Worker, and moves the master [C] key into /dev/tpmrm0.
#   2. One RSA-3072 PKCS#8 private key + CSR per relay email address for S/MIME enrollment
#      (seeded from TPM 2.0 TRNG when --tpm is enabled).
#
# Usage:
#   ./scripts/keygen.sh --name "Your Name" --email me@pgp.example.com [--email alias@pgp.second.example] [--dir ./keys] [--expire 2y] [--tpm]

NAME=""
KEY_DIR="${KEY_DIR:-${HOME}/pgp-gateway-keys}"
EXPIRE="2y"
USE_TPM=false
EMAILS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) NAME="$2"; shift 2 ;;
    --email) EMAILS+=("$2"); shift 2 ;;
    --dir) KEY_DIR="$2"; shift 2 ;;
    --expire) EXPIRE="$2"; shift 2 ;;
    --tpm) USE_TPM=true; shift ;;
    -h|--help)
      sed -n '3,14p' "$0"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${NAME}" || "${#EMAILS[@]}" -eq 0 ]]; then
  echo "Usage: $0 --name \"Your Name\" --email me@pgp.example.com [--email second@pgp.other.example] [--dir DIR] [--expire 2y] [--tpm]" >&2
  exit 1
fi

for cmd in gpg openssl; do
  command -v "${cmd}" >/dev/null 2>&1 || { echo "Missing required command: ${cmd}" >&2; exit 1; }
done

if ${USE_TPM}; then
  [[ -c /dev/tpmrm0 ]] || { echo "ERROR: /dev/tpmrm0 not found for --tpm mode." >&2; exit 1; }
  command -v tpm2_getrandom >/dev/null 2>&1 || { echo "Missing required command for --tpm: tpm2_getrandom" >&2; exit 1; }
fi

mkdir -p "${KEY_DIR}" && chmod 700 "${KEY_DIR}"
TMP_DIR="$(mktemp -d)"
trap 'shred -u "${TMP_DIR}"/* 2>/dev/null || true; rm -rf "${TMP_DIR}"' EXIT

PRIMARY_EMAIL="${EMAILS[0]}"

sanitize_slug() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9._-]/-/g'
}

# 1. Generate OpenPGP keypair
if ${USE_TPM}; then
  echo "[PGP] Generating Certify-only Ed25519 master key (master [C] will be moved to TPM 2.0)..."
  gpg --batch --full-generate-key <<EOF
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert
Name-Real: ${NAME}
Name-Email: ${PRIMARY_EMAIL}
Expire-Date: 0
%commit
EOF
else
  echo "[PGP] Generating Ed25519/Cv25519 OpenPGP keypair..."
  gpg --batch --full-generate-key <<EOF
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert,sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: ${NAME}
Name-Email: ${PRIMARY_EMAIL}
Expire-Date: ${EXPIRE}
%commit
EOF
fi

FPR="$(gpg --list-secret-keys --with-colons "${PRIMARY_EMAIL}" | awk -F: '/^fpr:/{print $10; exit}')"
echo "[PGP] Primary fingerprint: ${FPR}"

for ((i = 1; i < ${#EMAILS[@]}; i++)); do
  gpg --quick-add-uid "${FPR}" "${NAME} <${EMAILS[i]}>"
done

if ${USE_TPM}; then
  gpg --quick-add-key "${FPR}" ed25519 sign "${EXPIRE}"
  gpg --quick-add-key "${FPR}" cv25519 encrypt "${EXPIRE}"
fi

gpg --output "${KEY_DIR}/pgp-revoke.asc" --gen-revoke "${FPR}"
chmod 600 "${KEY_DIR}/pgp-revoke.asc"

gpg --armor --export "${FPR}" > "${KEY_DIR}/pgp-public.asc"
if ${USE_TPM}; then
  gpg --armor --export-secret-subkeys "${FPR}" > "${KEY_DIR}/pgp-private.asc"
  echo "[TPM] Moving OpenPGP Master [C] key into TPM 2.0..."
  if printf 'keytotpm\ny\nsave\n' | gpg --command-fd 0 --edit-key "${FPR}"; then
    echo "[OK] OpenPGP Master [C] key is now hardware-bound in TPM 2.0."
  else
    echo "[WARN] Run manually to finish moving master key to TPM: gpg --edit-key ${FPR} -> keytotpm -> save"
  fi
else
  gpg --armor --export-secret-keys "${FPR}" > "${KEY_DIR}/pgp-private.asc"
fi
chmod 600 "${KEY_DIR}/pgp-private.asc"

# 2. Generate one RSA-3072 PKCS#8 S/MIME key + CSR per email address
SMIME_KEYS=()
for email in "${EMAILS[@]}"; do
  slug="$(sanitize_slug "${email}")"
  key_file="${KEY_DIR}/smime-${slug}-key.pem"
  csr_file="${KEY_DIR}/smime-${slug}.csr"

  if ${USE_TPM}; then
    seed_file="${TMP_DIR}/tpm-seed-${slug}.bin"
    tpm2_getrandom --output "${seed_file}" 128
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
      -rand "${seed_file}" -out "${key_file}"
  else
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "${key_file}"
  fi
  chmod 600 "${key_file}"
  SMIME_KEYS+=("smime-${slug}-key.pem")

  openssl req -new \
    -key "${key_file}" \
    -out "${csr_file}" \
    -subj "/CN=${email}/emailAddress=${email}" \
    -addext "subjectAltName=email:${email}" \
    -addext "keyUsage=digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=emailProtection"
  echo "[S/MIME] Generated ${key_file} and ${csr_file}"
done

# 3. Optional TPM-sealed local backup via systemd-creds
if ${USE_TPM} && command -v systemd-creds >/dev/null 2>&1; then
  tar -cf "${TMP_DIR}/private-keys.tar" -C "${KEY_DIR}" pgp-private.asc pgp-revoke.asc "${SMIME_KEYS[@]}"
  if systemd-creds encrypt --with-key=tpm2 "${TMP_DIR}/private-keys.tar" "${KEY_DIR}/private-keys.tar.tpm2.cred" 2>/dev/null; then
    chmod 600 "${KEY_DIR}/private-keys.tar.tpm2.cred"
    echo "[TPM] Sealed backup written to ${KEY_DIR}/private-keys.tar.tpm2.cred"
  fi
fi

echo ""
echo "=== Generated files in ${KEY_DIR} ==="
ls -la "${KEY_DIR}"
