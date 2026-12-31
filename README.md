# Cloudflare Workers Bidirectional OpenPGP + S/MIME Email Gateway (`pgp.example.com`)

A zero-client-plugin, bidirectional encrypted email gateway running on **Cloudflare Workers**, **Cloudflare Email Routing**, and **Resend SMTPS** (`smtp.resend.com:465` over `cloudflare:sockets`).

It supports **both OpenPGP (RFC 3156)** via `openpgp` v6 and **S/MIME (RFC 8551 / RFC 5652)** via `pkijs` v4 + `asn1js` v4 using native WebCrypto (`crypto.subtle`), with binary-safe `Uint8Array` MIME handling for 8bit attachments, a 9-tier key/certificate discovery waterfall, inline Apple Mail verification banners, streamlined `r+<token>@` & `send@` addressing, and RFC 5322 single-thread preservation across Resend/SES `Message-ID` rewriting.

## What's New in (Post-Audit Precision Hardening)

- **TypeScript & Test Suite Fixes**: Added `"passthrough"` to `InboundProcessResult["mode"]` for CMS `CompressedData`/unknown content types, fixed household secret naming allowlist (`MEMBER_PGP_*` / `MEMBER_SMIME_*`) while keeping core secrets blocked, updated `computeShortReplyToken` test signatures, and added regression tests.
- **Crypto, PKI & WKD Fixes**: Multi-signature OpenPGP verification in `verifyInboundSignature()`, raw ASN.1 EKU fallback + bounded `Map` identity cache + multi-`signerInfo` CMS verification + cert-expiry-capped KV TTL + email-less DANE `SMIMEA` rejection in `src/smime.ts`; HTTPS-only redirects, `validateOpenPgpKeyBytes` on inbound Autocrypt headers, transient-error negative-cache suppression, unverified `ubuntu_hkp` cache isolation, and WKD hash domain re-verification in `src/wkd.ts`.
- **MIME, SMTP & Route Isolation**: Charset-aware decoding + `charset="utf-8"` header rewriting, `quoted-printable` round-trip in `To:` stripping, balanced HTML banner stripping, multi-level `WARNING:`/`UNSIGNED EMAIL` plaintext banner stripping, RFC 2231 non-ASCII attachment filenames & `.asc` decoding, `multipart/mixed` banner recursion, leading-HTML directive anchoring, post-dot-stuffing SMTP size check, idempotency-gated `DATA commit` retries, non-blocking `socket.close()`, per-route `_PREV` key isolation, RFC 5322 comment/quote-safe DMARC checks, and `scripts/*.sh` safety guards.

## What's New in (Production Hardening Release)

- **Critical Runtime & Syntax Fixes**: Eliminated all unescaped newline literals in `src/mime.ts` and `src/wkd.ts`, replaced `decoder.decode` with `decoderAscii.decode` across MIME helpers, fixed `outboundPolicy` -> `corrPolicy` in `src/index.ts`, fixed `pkcs8: ArrayBuffer` typing in `src/smime.ts`, and restored all missing test imports + `Buffer`-free WebCrypto helpers in `test/pgp-router.test.ts`.
- **Security & Anti-Spoofing Hardening**: Anchored `hasPassingOutboundAuth()` strictly to Cloudflare's `authserv-id` (fail-closed), switched `timingSafeEqualString()` to SHA-256 constant-time comparison, locked `getEnvStringSecret()` to an explicit `PGP_*`/`SMIME_*` allowlist with core-secret denylist, enforced `ownerRoute` isolation on `r+<token>@` tokens, added KV prefix allowlists + private-key redaction on `/admin/kv`, added CSP/`X-Frame-Options`/`Referrer-Policy` headers on `GET /`, and added 256 KiB size cap + bounce-loop guard on `POST /webhooks/resend`.
- **Crypto, PKI & Interop Hardening**: Added bounded multi-user private-key cache (`Map`, max 8) and multi-signature `verifyAnyOpenPgpSignature` in `src/pgp.ts`; hardened `certSupportsEncryption` (EKU + `asn1js.fromBER` + `unusedBits`), `isCertificateCurrentlyValid` (fail-closed), DANE `SMIMEA` usage/email/TTL validation, dual-key CA chain verification, and AES-256-CBC enforcement in `src/smime.ts`; migrated Proton HKP to `mail-api.proton.me`, added WKD secondary KV hash index (`wkd-hash:<domain>:<hash>`) for household users, and fixed binary `wkd:<email>` storage for Proton `.asc` attachments.
- **Workers Runtime & SMTP Hardening**: Added `limits.cpu_ms = 30000` and `MAX_RAW_BYTES = "12000000"` in `wrangler.jsonc`, zero-copy `rawMimeEntityBytes` handoff, SMTP 64 KiB / 100-line response caps, implicit-TLS port guard (`465`/`2465`), and `python3`-only hex conversion in `scripts/generate-dane-records.sh`.

## Architecture Overview

```text
INBOUND (External PGP or S/MIME -> Apple Mail / iCloud Mail)
  External Sender ---> me@pgp.example.com (Cloudflare Email Routing)
        |
        v
  Cloudflare Worker (src/index.ts)
    1. Auto-detects OpenPGP (RFC 3156 / inline) OR S/MIME (RFC 8551 pkcs7-mime / pkcs7-signature)
    2. Verifies signature via 9-tier key waterfall (OpenPGP) or CMS X.509 / CA chain (S/MIME)
    3. Auto-caches inbound Autocrypt headers & verified S/MIME sender certs in PGP_ROUTING_KV
    4. Decrypts (binary-safe Uint8Array, restoring Protected Subject headers & 8bit attachments)
       - Mode "decrypt_to_plaintext" (default): injects visible inline verification banner
       - Mode "retain_encryption": forwards encrypted mail untouched or encrypts plaintext inbound
       - Mode "reencrypt_smime": re-encrypts decrypted mail to your S/MIME cert for native Apple Mail lock
    5. Seeds `References` with external `Message-ID` & saves `r+<10-hex>@` + `preferredProtocol` in KV
    6. Rewrites `From` / `Reply-To` -> `"Sender (PGP)" <r+<token>@pgp.example.com>`
        |
        v
  Resend SMTPS (smtp.resend.com:465) ---> me@example.com (iCloud Mail / Apple Mail)

OUTBOUND (Apple Mail / iCloud Mail -> External PGP or S/MIME)
  Apple Mail (From: me@example.com)
    - Hit Reply -> r+<token>@pgp.example.com (auto-matches sender's PGP or S/MIME protocol)
    - New Thread -> send@pgp.example.com with leading To:, Cc:, Protocol: lines
    - Fallback   -> out+<local>=<domain>@pgp.example.com or POST /send
        |
        v
  Cloudflare Worker (src/index.ts)
    1. Verifies sender is in ALLOWED_OUTBOUND_SENDERS + passing DMARC (or SPF+DKIM)
    2. Strips leading To:/Cc:/Protocol: lines from both text/plain & Apple Mail HTML
    3. Restores external `In-Reply-To` & preserves Apple Mail `Message-ID` in `References`
    4. Discovers each recipient's key/cert (S/MIME KV/DANE SMIMEA or 9-tier OpenPGP waterfall)
    5. Signs & encrypts per recipient (RFC 3156 PGP/MIME or RFC 8551 S/MIME AES-256-CBC + SHA-256)
    6. Rewrites `From` / `Reply-To` -> me@pgp.example.com
        |
        v
  Resend SMTPS (smtp.resend.com:465) ---> Arbitrary External Recipient(s)
```

## Project Layout

- `src/index.ts` — Worker `email()` and `fetch()` entrypoints (inbound/outbound pipelines, WKD server, `POST /send`, `/health`, `/admin/kv`)
- `src/pgp.ts` — OpenPGP.js v6 binary-safe encryption, decryption, detached signing, verification, and Protected Headers handling
- `src/smime.ts` — PKIjs v4 + ASN1js v4 WebCrypto RFC 8551 S/MIME encryption (`EnvelopedData` AES-256-CBC), detached signing (`smime.p7s` + `sMIMECapabilities`), decryption, verification, and DANE `SMIMEA` (RFC 8162) discovery
- `src/wkd.ts` — 9-tier OpenPGP key discovery waterfall, Autocrypt header caching, and built-in WKD server (`/.well-known/openpgpkey/...`)
- `src/mime.ts` — Binary-safe `Uint8Array` MIME parser/builder, inline HTML/plaintext verification banner injection, and multi-line `To:`/`Cc:`/`Protocol:` directive stripping
- `src/threading.ts` — Deterministic short KV reply tokens (`r+<10-hex>@`) and bidirectional RFC 5322 `In-Reply-To`/`References` thread preservation
- `src/resend.ts` — Implicit TLS SMTPS client (`smtp.resend.com:465`) using `cloudflare:sockets`
- `src/types.ts` — TypeScript interfaces and environment bindings
- `scripts/verify-dns.sh` — Live DNS & WKD endpoint verification script
- `scripts/generate-dane-records.sh` — Generates exact RFC 7929 `OPENPGPKEY` and RFC 8162 `SMIMEA` DNS records + Cloudflare API commands
- `scripts/manage-kv.sh` — Wrangler CLI wrapper for inspecting and managing `PGP_ROUTING_KV`
- `test/pgp-router.test.ts` — Full Vitest Cloudflare Workers pool test suite

---

## Step-by-Step Setup Guide

### Step 1: DNS & Cloudflare Email Routing (`pgp.example.com`)

Isolating the gateway on `pgp.example.com` keeps apex `example.com` iCloud Mail (`mx01/02.mail.icloud.com`, `include:icloud.com`, `sig1._domainkey`, `_dmarc`) completely untouched.

| Hostname | Purpose | DNS Records |
| :--- | :--- | :--- |
| `example.com` | Apex iCloud Mail | Existing iCloud `MX`, `SPF`, `sig1._domainkey`, `_dmarc` (`p=reject`) — untouched |
| `pgp.example.com` | Inbound Email Routing + Resend DKIM | Cloudflare `MX` (`route1-3.mx.cloudflare.net`), `SPF`, `cf2024-1._domainkey.pgp`, plus Resend `TXT` `resend._domainkey.pgp` (DNS-only) |
| `send.pgp.example.com` | Resend Return-Path / Envelope SPF | Resend `MX` + `TXT` SPF (`include:amazonses.com ~all`) (DNS-only) |
| `openpgpkey.pgp.example.com` | Advanced WKD (optional) | Worker Custom Domain route |

1. **Enable Subdomain Email Routing**: In Cloudflare Dashboard, open **Compute > Email Service > Email Routing > `example.com` > Settings > Subdomains** and add `pgp.example.com`.
2. **Turn Subaddressing ON**: Under **Settings** for `pgp.example.com`, enable **Subaddressing (plus addressing)**. (Catch-all rules are apex-only on Cloudflare; Subaddressing routes `<base>+<tag>@` to the literal `<base>@` rule.)
3. **Add Four Literal Routing Rules** (all pointing to **Send to a Worker** -> `pgp-email-router`):
   - `me@pgp.example.com` — inbound OpenPGP + S/MIME mail
   - `r@pgp.example.com` — short KV reply tokens (`r+<token>@pgp.example.com`)
   - `send@pgp.example.com` — new outbound compose with leading `To:` / `Cc:` / `Protocol:` directives
   - `out@pgp.example.com` — stateless `out+<local>=<domain>@pgp.example.com` and `X-PGP-Target-To` fallback
4. **Verify Destination Addresses**: If you plan to use `INBOUND_MODE="retain_encryption"` (which uses `message.forward()`), verify `me@example.com` under Email Routing Destination Addresses.
5. **Add `pgp.example.com` in Resend**:
   - In Resend Dashboard (**Domains > Add Domain**), add `pgp.example.com` and keep **Enable Receiving OFF** (so Resend does not request an inbound MX on `pgp.example.com`).
   - Add Resend's generated records (`TXT` `resend._domainkey.pgp` and `MX`/`TXT` on `send.pgp`) in Cloudflare DNS as **DNS-only (grey cloud)**.
   - DMARC inherits `_dmarc.example.com` (`v=DMARC1; p=reject`), and Resend's DKIM signs `d=pgp.example.com` for strict alignment.
6. **Optional WKD Custom Domains**: Bind Worker Custom Domains `pgp.example.com` (Direct WKD) and `openpgpkey.pgp.example.com` (Advanced WKD) so external PGP clients auto-discover your key.

---

### Step 2: Prepare Your OpenPGP Key

Add `me@pgp.example.com` as a User ID on your existing GPG key and export minimal public + secret blocks:

```bash
gpg --list-secret-keys --keyid-format=long
export KEY_FPR="<YOUR_40_CHAR_FINGERPRINT>"

gpg --quick-add-uid "$KEY_FPR" "Gateway Owner <me@pgp.example.com>"
gpg --armor --export-options export-minimal --export "$KEY_FPR" > pgp-public.asc
gpg --armor --export-secret-keys "$KEY_FPR" > pgp-private.asc
```

Optional: upload `pgp-public.asc` to `https://keys.openpgp.org/upload` and click the verification email sent to `me@pgp.example.com`.

---

### Step 3: Prepare Your Free Trusted S/MIME Certificate (Optional but Recommended)

1. Request a free 1-year publicly trusted Mailbox Validated S/MIME certificate for `me@pgp.example.com` from **Actalis** (`https://www.actalis.com/s-mime-certificates`) once `me@pgp.example.com` can receive mail (or use WISeKey / Sectigo / DigiCert).
2. Download the password-protected `.p12` / `.pfx` bundle.
3. Extract the certificate chain (leaf first, intermediates after) and unencrypted PKCS#8 private key:

```bash
openssl pkcs12 -in my-smime.p12 -clcerts -nokeys -out smime-leaf.pem
openssl pkcs12 -in my-smime.p12 -cacerts -nokeys -out smime-chain.pem
cat smime-leaf.pem smime-chain.pem > smime-cert.pem

openssl pkcs12 -in my-smime.p12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt -out smime-key.pem
```

4. **Install on macOS / iOS** (for native Apple Mail S/MIME or `INBOUND_MODE="reencrypt_smime"`):
   - **macOS**: Double-click `my-smime.p12` -> import into **login** Keychain with the `.p12` password -> restart Apple Mail.
   - **iOS / iPadOS**: AirDrop `my-smime.p12` (or open from iCloud Drive / Files) -> **Settings > General > VPN & Device Management > Profile Downloaded > Install** -> then **Settings > Apps > Mail > Mail Accounts > [Account] > Account Settings > Advanced > S/MIME** -> toggle **Sign** / **Encrypt by Default** as desired.
   - **Important**: Never delete expired S/MIME private keys from Keychain/iOS—you still need them to decrypt older archived emails.

---

### Step 4: Create KV Namespace, Upload Secrets, Test, & Deploy

Requires **Node.js 20+** locally.

```bash
npm install
npm run typecheck
npm test

# Create KV namespace for short reply tokens, S/MIME cert auto-cache, Autocrypt cache, & key caching
npx wrangler kv namespace create PGP_ROUTING_KV
# Paste the returned namespace id into `kv_namespaces` in wrangler.jsonc

# Upload Worker secrets
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put PGP_PUBLIC_KEY < pgp-public.asc
npx wrangler secret put PGP_PRIVATE_KEY < pgp-private.asc
npx wrangler secret put PGP_PRIVATE_KEY_PASSPHRASE

# Optional S/MIME secrets (for RFC 8551 S/MIME interop & reencrypt_smime mode)
npx wrangler secret put SMIME_CERT_PEM < smime-cert.pem
npx wrangler secret put SMIME_PRIVATE_KEY_PEM < smime-key.pem
# Optional: npx wrangler secret put SMIME_TRUSTED_CA_PEM < ca-bundle.pem

# Optional Bearer token to enable POST /send and /admin/kv REST endpoints
npx wrangler secret put OUTBOUND_API_TOKEN

# Deploy
npx wrangler deploy

# Remove temporary local key exports
shred -u pgp-public.asc pgp-private.asc smime-leaf.pem smime-chain.pem smime-cert.pem smime-key.pem 2>/dev/null || \
  rm -f pgp-public.asc pgp-private.asc smime-leaf.pem smime-chain.pem smime-cert.pem smime-key.pem
```

---

### Step 5: Publish DANE `OPENPGPKEY` (RFC 7929) & `SMIMEA` (RFC 8162) Records (Optional)

1. Enable **DNSSEC** on `example.com` in Cloudflare (**DNS > Settings > DNSSEC > Enable DNSSEC**) and add the DS record at your registrar.
2. Generate exact BIND zone lines and Cloudflare DNS API commands for `me@pgp.example.com`:

```bash
./scripts/generate-dane-records.sh \
  me@pgp.example.com \
  "$KEY_FPR" \
  ./smime-leaf.pem
```

Exact 28-byte SHA-256 owner names for `me@pgp.example.com`:
- `OPENPGPKEY` (`TYPE61`): `2744ccd10c7533bd736ad890f9dd5cab2adb27b07d500b9493f29cdc._openpgpkey.pgp.example.com`
- `SMIMEA` (`TYPE53`): `2744ccd10c7533bd736ad890f9dd5cab2adb27b07d500b9493f29cdc._smimecert.pgp.example.com`

---

### Step 6: Verify DNS, WKD, & End-to-End Apple Mail Loop

```bash
./scripts/verify-dns.sh pgp.example.com example.com me
npx wrangler tail pgp-email-router --format pretty
```

1. Send a signed + encrypted OpenPGP or S/MIME test email to `me@pgp.example.com`.
2. Confirm arrival in Apple Mail with the green inline `[PGP SIGNATURE VERIFIED]` or `[S/MIME SIGNATURE VERIFIED]` banner and rewritten `From`/`Reply-To` (`r+<token>@pgp.example.com`).
3. Hit **Reply** in Apple Mail (sending from an address in `ALLOWED_OUTBOUND_SENDERS`) and send a plaintext reply.
4. Check **Resend Dashboard > Emails/Logs** for `250 OK` delivery and confirm the external recipient receives an encrypted reply in the **same single thread**.

---

## Daily Usage Reference

### Composing New Encrypted Threads (`send@pgp.example.com`)

Send a normal email from Apple Mail / iOS Mail to `send@pgp.example.com` with a leading directive block:

```text
To: alice@example.com, bob@example.org
Cc: carol@example.net
Protocol: smime

Body starts here. All directive lines above are stripped from both plain text and HTML!
```

- `To:` (required): one or more comma-separated addresses
- `Cc:` (optional): one or more comma-separated addresses (encrypted per recipient, sharing one `Message-ID` and full `To:`/`Cc:` headers)
- `Protocol:` (optional): `smime`, `pgp`, or `auto`

### Key & Certificate Discovery Waterfall

**OpenPGP (`KEY_DISCOVERY_ORDER`)**:
1. `kv_override` — manually pinned key in KV (`key:<email>`)
2. `kv_cache` — TTL-cached key in KV (`wkd:<email>`)
3. `wkd` — Advanced (`openpgpkey.<domain>`) then Direct (`<domain>/.well-known/openpgpkey`)
4. `dane` — RFC 7929 `OPENPGPKEY` (`TYPE61`) via Cloudflare DoH (`AD=true` enforced by `DANE_REQUIRE_DNSSEC`)
5. `keys_openpgp_org` — Verifying Keyserver (`https://keys.openpgp.org/vks/v1/by-email/<email>`)
6. `mailvelope` — Mailvelope Key Server JSON API
7. `proton_hkp` — Proton Mail Public Key API (`https://mail-api.proton.me/pks/lookup`)
8. `ubuntu_hkp` — Ubuntu Keyserver HKP (strict exact-UID email match enforced)
9. `autocrypt_cache` — Keys auto-harvested from inbound `Autocrypt:` headers (`autocrypt:<email>`)

**S/MIME**:
1. `smime_kv_cache` — Pinned or auto-cached X.509 cert from verified inbound S/MIME mail (`smime-cert:<email>`)
2. `dane_smimea` — RFC 8162 `SMIMEA` (`TYPE53`) via Cloudflare DoH (`AD=true` enforced by `DANE_REQUIRE_DNSSEC`)

### Managing `PGP_ROUTING_KV` (CLI & `/admin/kv` REST API)

```bash
# CLI via Wrangler
./scripts/manage-kv.sh list reply:
./scripts/manage-kv.sh inspect reply:8f3a2c1b9e
./scripts/manage-kv.sh pin-pgp alice@example.com ./alice-pub.asc
./scripts/manage-kv.sh pin-smime bob@example.org ./bob-smime.pem
./scripts/manage-kv.sh delete key:alice@example.com

# Worker REST API (requires OUTBOUND_API_TOKEN secret)
curl -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" "https://pgp.example.com/admin/kv?prefix=reply:"
curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" --data-binary @./alice-pub.asc "https://pgp.example.com/admin/kv/key/alice@example.com"
curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" --data-binary @./bob-smime.pem "https://pgp.example.com/admin/kv/smime-cert/bob@example.org"
curl -X DELETE -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" "https://pgp.example.com/admin/kv/key:alice@example.com"
```

---

## Configuration Reference (`wrangler.jsonc`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `RELAY_DOMAIN` | `pgp.example.com` | Subdomain routed to this Worker |
| `RELAY_FROM` | `me@pgp.example.com` | Outgoing From/Reply-To identity (must be verified in Resend) |
| `INBOUND_TARGET_DOMAIN` | `example.com` | Target domain for dynamic inbound forwarding |
| `DEFAULT_DESTINATION` | `me@example.com` | Fallback destination mailbox |
| `INBOUND_MODE` | `decrypt_to_plaintext` | `decrypt_to_plaintext`, `retain_encryption`, or `reencrypt_smime` |
| `OUTBOUND_PROTOCOL` | `auto` | `auto` (matches correspondent), `pgp`, or `smime` |
| `OUTBOUND_SIGNED_FALLBACK_PROTOCOL` | `pgp` | `pgp` or `smime` when no encryption key/cert is found |
| `INJECT_VERIFICATION_BANNER` | `true` | Injects visible inline PGP/S/MIME status banner into text & HTML |
| `REWRITE_REPLY_ADDRESS` | `true` | Rewrites inbound From/Reply-To so Apple Mail Reply auto-routes outbound |
| `REPLY_ADDRESS_STYLE` | `auto` | `auto` (`r+<token>@` when KV bound), `short_token`, or `encoded_out` |
| `REPLY_TOKEN_TTL_SECONDS` | `7776000` | KV TTL for short reply tokens (90 days) |
| `KEY_DISCOVERY_ORDER` | `wkd,dane,keys_openpgp_org,mailvelope,proton_hkp,ubuntu_hkp,autocrypt_cache` | Ordered OpenPGP key discovery fallback waterfall |
| `DANE_REQUIRE_DNSSEC` | `true` | Require DNSSEC `AD=true` for DANE `OPENPGPKEY` & `SMIMEA` |
| `OUTBOUND_REQUIRE_ENCRYPTION` | `false` | If `true`, reject outbound mail when no recipient key/cert is found |
| `PROTECT_SUBJECT` | `false` | If `true`, hides outer Subject (`...`) on encrypted OpenPGP mail |
| `REQUIRE_OUTBOUND_AUTH` | `true` | Require `dmarc=pass` (or `spf=pass` + `dkim=pass`) on outbound triggers |
| `ALLOWED_OUTBOUND_SENDERS` | `me@example.com,...` | Comma-separated authorized sender addresses |
| `RESEND_SMTP_HOST` / `PORT` | `smtp.resend.com` / `465` | Resend SMTPS implicit TLS endpoint |

## What's New in (Security, MIME, Discovery, Key-Card & Hardened SMTPS)

- **Critical Security Hardening**:
  - Rejects email-less S/MIME certificates (`certEmails.length > 0`) and guards against silent TOFU cache poisoning (`smime-cert:<email>` will not be overwritten on thumbprint mismatch without CA verification).
  - **TOFU Fingerprint-Drift Warnings**: tracks verified sender fingerprints in `tofu:<email>` and switches the inline banner to an amber `WARNING: KEY CHANGED (TOFU DRIFT)` alert when a key silently rotates.
  - **Key/Cert Validity Checks**: rejects revoked, expired, or non-encrypting OpenPGP keys and expired X.509 certificates during outbound discovery so fallback tiers can succeed.
  - **Strict Outbound Trigger Auth & Replay Dedupe**: parses authoritative Cloudflare `Authentication-Results` entries (stopping spoofed header bypasses) and enforces 24h `Message-ID` replay deduplication (`outbound-seen:<sha256>`).
  - **Fail-Closed `reencrypt_smime`**: refuses silent plaintext fallback if `SMIME_CERT_PEM` is missing/expired, preserves Protected Subjects inside the encrypted payload, and supports optional `SMIME_REENCRYPT_CIPHER` (`AES-CBC` default, `AES-GCM` opt-in).
  - **Mailbox-Scoped Reply Tokens (`reply-v2`)** & 900-byte `References` pruning.
- **MIME & Dark-Mode Safety**:
  - Full RFC 2045 `quoted-printable` decoding/re-encoding for banner injection and `To:`/`Cc:`/`Protocol:` directive stripping, plus anti-spoofing neutralization of inbound `data-pgp-gateway-banner` divs.
  - RFC 2047 `decodeRfc2047()` / `encodeRfc2047Header()`, atomic `multipart/related` (`start` CID) preservation, byte-for-byte `text/calendar` passthrough, and Apple Mail dark-mode-safe translucent banners.
- **Discovery, Onboarding & Ops**:
  - **Static Key-Card Page** at `GET /` with direct downloads at `/key.asc`, `/smime.cer`, and `/smime.pem`.
  - **Negative Caching** (`wkd-miss:` / `smime-miss:`), **Two-Stage Parallel Racing** (including parallel S/MIME + OpenPGP discovery in `auto` mode), and **Isolate-Level Memoization** of static keys/certs.
  - **Outbound `Autocrypt` Level 1** header emission (`EMIT_AUTOCRYPT_HEADER="true"`).
  - **Dual-Mode `/health`**: minimal `{ status: "ok" | "degraded" }` publicly, or full secret/KV/expiry/DLQ diagnostics with `Authorization: Bearer <OUTBOUND_API_TOKEN>`.
  - **Hardened Resend SMTPS**: per-phase timeouts (8s connect / 10s cmd / 20s DATA), `Resend-Idempotency-Key`, 1 bounded transient `4xx` retry, pre-flight wire size guardrails (19 MiB iCloud / 25 MiB outbound), and loop-safe metadata-only owner DSNs on permanent failure.


## What's New in - **Async Bounce & Delivery Webhook (`POST /webhooks/resend`)**: Verifies Resend's Svix HMAC-SHA256 signatures via Web Crypto (`RESEND_WEBHOOK_SECRET`), deduplicates event IDs for 48 hours in KV (`wh:<svix-id>`), archives dead-letter metadata (`__ops:dlq:*`), and notifies the owner via loop-safe `sendOwnerFailureDsn()` on `email.bounced`, `email.failed`, or `email.suppressed`.
- **Weekly Key & S/MIME Expiry Cron (`"0 14 * * 1"`)**: Automatically inspects the primary OpenPGP key and S/MIME X.509 certificate every Monday at 14:00 UTC, sending deduplicated warning (`<= 30d`), critical (`<= 7d`), or expired alerts (`__ops:alert:*`).
- **Zero-Downtime Key Rotation (`*_PREV`)**: Set `PGP_PRIVATE_KEY_PREV` (+ `PGP_PRIVATE_KEY_PREV_PASSPHRASE`) and/or `SMIME_PRIVATE_KEY_PEM_PREV` (+ `SMIME_CERT_PEM_PREV`) during rotation so in-flight messages encrypted to your old key still decrypt seamlessly.
- **Autocrypt-Gossip on Group Threads**: When `EMIT_AUTOCRYPT_GOSSIP=true` and an outbound encrypted OpenPGP email has multiple recipients, each recipient's inner encrypted `protectedHeaders` includes `Autocrypt-Gossip:` headers for the other peers.
- **One-Click Contact Card (`GET /contact.vcf`)**: Serves an RFC 6350 vCard 4.0 referencing `/key.asc` (and `/smime.cer` when configured), linked from the `/` key-card landing page.
- **Multi-Domain Support (`RELAY_DOMAINS_JSON`)**: Run both `pgp.example.com` and `pgp.family.example` from a single Worker deployment with domain-scoped WKD serving, `send@` / `r+<token>@` triggers, and lossless `+tag` subaddress preservation (`me+bank@pgp.example.com` -> `owner+bank@example.com`).
- **Per-Correspondent Policies & Household Onboarding**:
  - Override protocol or strict encryption per email or domain via `PUT /admin/kv/policy/<email-or-@domain>`.
  - Onboard additional household users (e.g., `member@pgp.family.example`) with `PUT /admin/kv/route/member@pgp.family.example`, `PUT /admin/kv/sender/member@family.example`, and per-user Wrangler secrets (`MEMBER_PGP_PRIVATE_KEY`, `MEMBER_PGP_PASSPHRASE`).


## What's New in (Interoperability Hardening)

- **Apple Mail Group Reply Protection**: Encrypted inbound group threads store `groupCc` in the short reply token (`r+<token>@`) and emit `X-PGP-Group-CC`, so hitting **Reply** in Apple Mail automatically replies encrypted to the full group with `Autocrypt-Gossip:` instead of leaking plaintext to `Cc:` on Reply-All.
- **Echoed Banner Scrubbing on All Outbound Replies**: Strips `data-pgp-gateway-banner="1"` HTML blocks and plaintext gateway banners from quoted replies on both `r+<token>@` and `send@`.
- **Proton Mail `.asc` Attachment Auto-Caching**: Automatically extracts and caches `application/pgp-keys` (`.asc`) attachments matching the sender's email (with TOFU mid-validity poisoning protection) so Proton custom-domain users without WKD can be replied to encrypted immediately.
- **Protected Headers (`protected-headers="v1"`) on Email-Triggered Replies**: Injects `Subject:`, `From:`, `To:`, `Autocrypt-Gossip:`, and `; protected-headers="v1"` directly into `rawMimeEntityBase64` outbound replies from Apple Mail.
- **Gmail & Enterprise S/MIME Hardening**:
  - Checks X.509 `KeyUsage` (`2.5.29.15`) before caching inbound S/MIME certs, preventing `digitalSignature`-only dual-key enterprise certs from breaking outbound encryption (and scanning `signedData.certificates` for a matching encryption cert).
  - Allows automatic TOFU renewal overwrite once a cached S/MIME cert has expired.
  - Adds optional `smimeRsaPadding: "RSAES-PKCS1-v1_5"` per-correspondent policy fallback for legacy S/MIME gateways (default `"RSA-OAEP"`).
- **Route Schema & Test Fixes**: Supports both `passphraseSecret` and `privateKeyPassphrase` secret-name pointers in KV route configs, and fixes unit test signatures/mocks.
