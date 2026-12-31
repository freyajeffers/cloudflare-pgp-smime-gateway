#!/usr/bin/env bash
set -euo pipefail

# Post-deploy end-to-end smoke test for Cloudflare Workers OpenPGP + S/MIME Email Gateway.
#
# Required env vars:
#   GW_DOMAIN           Primary gateway hostname (e.g. pgp.example.com)
#   OUTBOUND_API_TOKEN  Bearer token configured on the Worker
#
# Optional env vars / flags:
#   WKD_LOCAL_PART      Local-part to check on WKD (default: me)
#   SECONDARY_DOMAIN    Optional second relay domain configured in RELAY_DOMAINS_JSON
#   --test-webhook      Also test signed Svix bounce webhook against POST /webhooks/resend
#                       (requires RESEND_WEBHOOK_SECRET="whsec_...")
#   RUN_LIVE_SEND=1     Also test live Resend SMTPS outbound delivery (requires SMOKE_SEND_TO)

GW_DOMAIN="${GW_DOMAIN:?Set GW_DOMAIN (e.g. pgp.example.com)}"
SECONDARY_DOMAIN="${SECONDARY_DOMAIN:-}"
WKD_LOCAL_PART="${WKD_LOCAL_PART:-me}"
GW_URL="https://${GW_DOMAIN}"
TOKEN="${OUTBOUND_API_TOKEN:?Set OUTBOUND_API_TOKEN before running smoke tests}"
RUN_LIVE_SEND="${RUN_LIVE_SEND:-0}"
SMOKE_SEND_TO="${SMOKE_SEND_TO:-}"
RUN_WEBHOOK_TEST="${RUN_WEBHOOK_TEST:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --test-webhook)
      RUN_WEBHOOK_TEST=1
      shift
      ;;
    -h|--help)
      echo "Usage: GW_DOMAIN=pgp.example.com OUTBOUND_API_TOKEN=<token> $0 [--test-webhook]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

pass() { printf "  [PASS] %s\n" "$1"; }
fail() { printf "  [FAIL] %s\n" "$1" >&2; exit 1; }

echo "=== 1. /health (unauthenticated + authenticated) ==="
UNAUTH_JSON="$(curl -fsS --max-time 10 "${GW_URL}/health")"
echo "$UNAUTH_JSON" | jq -e '.ok == true and .status == "ok"' >/dev/null \
  && pass "Unauthenticated /health reports ok=true" \
  || fail "Unauthenticated /health failed: ${UNAUTH_JSON}"

AUTH_JSON="$(curl -fsS --max-time 10 -H "Authorization: Bearer ${TOKEN}" "${GW_URL}/health")"
echo "$AUTH_JSON" | jq -e '.ok == true and .kvReadable == true' >/dev/null \
  && pass "Authenticated /health reports ok=true and kvReadable=true" \
  || fail "Authenticated /health failed: ${AUTH_JSON}"

echo "=== 2. WKD Discovery (Direct + Optional Secondary Domain) ==="
WKD_HASH="$(python3 - "$WKD_LOCAL_PART" << 'PYEOF'
import hashlib, sys
alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
data = hashlib.sha1(sys.argv[1].lower().encode()).digest()
bits = "".join(f"{b:08b}" for b in data)
print("".join(alphabet[int(bits[i:i+5], 2)] for i in range(0, len(bits), 5)))
PYEOF
)"

for url in \
  "https://${GW_DOMAIN}/.well-known/openpgpkey/policy" \
  "https://${GW_DOMAIN}/.well-known/openpgpkey/hu/${WKD_HASH}?l=${WKD_LOCAL_PART}"; do
  code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 "$url" 2>/dev/null || true)"
  [[ "$code" == "200" ]] && pass "WKD 200: ${url}" || fail "WKD ${code:-ERR}: ${url}"
done

if [[ -n "$SECONDARY_DOMAIN" ]]; then
  sec_url="https://${SECONDARY_DOMAIN}/.well-known/openpgpkey/policy"
  sec_code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 "$sec_url" 2>/dev/null || true)"
  [[ "$sec_code" == "200" ]] && pass "Secondary WKD 200: ${sec_url}" || fail "Secondary WKD ${sec_code:-ERR}: ${sec_url}"
fi

echo "=== 3. /admin/kv Auth, Prefix Guard, and PUT/GET/DELETE Round-Trip ==="
bad_auth_code="$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer wrong-token" "${GW_URL}/admin/kv" 2>/dev/null || true)"
[[ "$bad_auth_code" == "401" ]] && pass "Bad Bearer token rejected with 401" || fail "Expected 401, got ${bad_auth_code:-ERR}"

bad_pfx_code="$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer ${TOKEN}" "${GW_URL}/admin/kv?prefix=invalid:" 2>/dev/null || true)"
[[ "$bad_pfx_code" == "400" ]] && pass "Disallowed KV list prefix rejected with 400" || fail "Expected 400, got ${bad_pfx_code:-ERR}"

TEST_TARGET="smoke-test@example.invalid"
curl -fsS -X PUT \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{"requireEncryption":true}' \
  "${GW_URL}/admin/kv/policy/${TEST_TARGET}" | jq -e '.ok == true' >/dev/null \
  && pass "PUT /admin/kv/policy/${TEST_TARGET}" \
  || fail "PUT /admin/kv/policy failed"

curl -fsS -H "Authorization: Bearer ${TOKEN}" \
  "${GW_URL}/admin/kv/policy:${TEST_TARGET}" | jq -e '.ok == true' >/dev/null \
  && pass "GET /admin/kv/policy:${TEST_TARGET}" \
  || fail "GET /admin/kv/policy failed"

curl -fsS -X DELETE -H "Authorization: Bearer ${TOKEN}" \
  "${GW_URL}/admin/kv/policy:${TEST_TARGET}" | jq -e '.ok == true' >/dev/null \
  && pass "DELETE /admin/kv/policy:${TEST_TARGET} (cleanup complete)" \
  || fail "DELETE /admin/kv/policy failed"

echo "=== 4. POST /send Validation + Optional Live Send ==="
bad_send_code="$(curl -sS -o /dev/null -w "%{http_code}" -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{"to":"invalid-email"}' \
  "${GW_URL}/send" 2>/dev/null || true)"
[[ "$bad_send_code" == "400" ]] && pass "POST /send rejects invalid recipient with 400" || fail "Expected 400, got ${bad_send_code:-ERR}"

if [[ "$RUN_LIVE_SEND" == "1" ]]; then
  [[ -n "$SMOKE_SEND_TO" ]] || fail "Set SMOKE_SEND_TO when RUN_LIVE_SEND=1"
  SEND_RES="$(curl -fsS -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    --data "{\"to\":\"${SMOKE_SEND_TO}\",\"subject\":\"Gateway Smoke Test\",\"text\":\"Automated end-to-end smoke test from ${GW_DOMAIN}.\"}" \
    "${GW_URL}/send")"
  echo "$SEND_RES" | jq -e '.ok == true' >/dev/null \
    && pass "Live POST /send succeeded -> ${SEND_RES}" \
    || fail "Live POST /send failed: ${SEND_RES}"
else
  echo "  [SKIP] Live POST /send skipped (re-run with RUN_LIVE_SEND=1 SMOKE_SEND_TO=you@example.com)"
fi

echo "=== 5. Optional Signed Svix Resend Bounce Webhook (--test-webhook) ==="
if [[ "$RUN_WEBHOOK_TEST" == "1" ]]; then
  WH_SECRET="${RESEND_WEBHOOK_SECRET:?Set RESEND_WEBHOOK_SECRET (whsec_...) when using --test-webhook}"
  SVIX_ID="msg_smoke_$(date +%s)"
  SVIX_TS="$(date +%s)"
  WH_PAYLOAD="{\"type\":\"email.bounced\",\"created_at\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"data\":{\"email_id\":\"em_smoke_${SVIX_TS}\",\"from\":\"${WKD_LOCAL_PART}@${GW_DOMAIN}\",\"to\":[\"bounced@example.invalid\"],\"subject\":\"[PGP-GW FAIL] Smoke test bounce\",\"bounce\":{\"type\":\"Permanent\",\"subType\":\"General\",\"message\":\"550 5.1.1 User unknown\"}}}"

  SVIX_SIG="$(python3 - "$WH_SECRET" "$SVIX_ID" "$SVIX_TS" "$WH_PAYLOAD" << 'PYEOF'
import base64, hashlib, hmac, sys
secret, svix_id, svix_ts, payload = sys.argv[1:5]
key = base64.b64decode(secret.removeprefix("whsec_"))
mac = hmac.new(key, f"{svix_id}.{svix_ts}.{payload}".encode(), hashlib.sha256).digest()
print("v1," + base64.b64encode(mac).decode())
PYEOF
)"

  bad_sig_code="$(curl -sS -o /dev/null -w "%{http_code}" -X POST \
    -H "Content-Type: application/json" \
    -H "svix-id: ${SVIX_ID}" \
    -H "svix-timestamp: ${SVIX_TS}" \
    -H "svix-signature: v1,aW52YWxpZHNpZ25hdHVyZQ==" \
    --data-raw "${WH_PAYLOAD}" \
    "${GW_URL}/webhooks/resend" 2>/dev/null || true)"
  [[ "$bad_sig_code" == "400" ]] \
    && pass "POST /webhooks/resend rejects invalid Svix signature with 400" \
    || fail "Expected 400 for invalid Svix signature, got ${bad_sig_code:-ERR}"

  WH_RES1="$(curl -fsS -X POST \
    -H "Content-Type: application/json" \
    -H "svix-id: ${SVIX_ID}" \
    -H "svix-timestamp: ${SVIX_TS}" \
    -H "svix-signature: ${SVIX_SIG}" \
    --data-raw "${WH_PAYLOAD}" \
    "${GW_URL}/webhooks/resend")"
  echo "$WH_RES1" | jq -e '.ok == true and .eventType == "email.bounced"' >/dev/null \
    && pass "Signed Svix bounce webhook accepted (200): ${WH_RES1}" \
    || fail "Signed Svix bounce webhook failed: ${WH_RES1}"

  WH_RES2="$(curl -fsS -X POST \
    -H "Content-Type: application/json" \
    -H "svix-id: ${SVIX_ID}" \
    -H "svix-timestamp: ${SVIX_TS}" \
    -H "svix-signature: ${SVIX_SIG}" \
    --data-raw "${WH_PAYLOAD}" \
    "${GW_URL}/webhooks/resend")"
  echo "$WH_RES2" | jq -e '.ok == true and .duplicate == true' >/dev/null \
    && pass "Svix 48h deduplication confirmed on replay: ${WH_RES2}" \
    || fail "Svix deduplication check failed: ${WH_RES2}"
else
  echo "  [SKIP] Signed Svix webhook test skipped (re-run with --test-webhook and RESEND_WEBHOOK_SECRET=whsec_...)"
fi

echo "=== ALL SMOKE TESTS PASSED ==="
