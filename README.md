# Cloudflare Workers Bidirectional PGP Pass-Through Email Router

A bidirectional Cloudflare Email Routing & Email Sending Worker built with **OpenPGP.js** (WebCrypto), **WKD (Web Key Directory)** key discovery + self-hosted WKD server, **sign/verify** support, and **binary-safe `Uint8Array`** MIME handling for 8bit attachments.

## Features

- **Inbound Pass-Through + Encrypt**:
  - Passes already-encrypted mail (`multipart/encrypted` or inline `-----BEGIN PGP MESSAGE-----`) straight through via `message.forward()` so original PGP and DKIM signatures remain untouched.
  - Encrypts plaintext inbound mail into RFC 3156 `multipart/encrypted` using your public key (or per-recipient keys stored in `PGP_ROUTING_KV`).
  - Verifies incoming RFC 3156 `multipart/signed` and inline cleartext signatures using the sender's public key discovered via **WKD**, stamping `X-PGP-Signature-Status` and `X-PGP-Signer-Fingerprint`.
  - Fail-closed: never falls back to plaintext if encryption fails (throws so Cloudflare returns a 4xx temporary SMTP error for sender retry).
- **Outbound Sign + WKD Encrypt**:
  - **Authenticated HTTP API (`POST /send`)**: Discovers any recipient's OpenPGP public key via **WKD** (Advanced then Direct method, cached in KV), signs with your private key, and encrypts to the recipient's key. If no WKD key is found, either sends an RFC 3156 `multipart/signed` message (`OUTBOUND_REQUIRE_ENCRYPTION=false`) or fails closed with HTTP `422` (`OUTBOUND_REQUIRE_ENCRYPTION=true`).
  - **Email-Triggered Outbound Relay**: Authorized senders listed in `ALLOWED_OUTBOUND_SENDERS` can send to `outbound@<RELAY_DOMAIN>` with an `X-PGP-Target-To: recipient@example.com` header to trigger the same WKD sign+encrypt pipeline.
- **Built-in WKD Server (`GET /.well-known/openpgpkey/...`)**: Serves your binary OpenPGP public key on both Direct and Advanced WKD paths plus `/policy` with CORS enabled.
- **Binary-Safe `Uint8Array` Handling**: Splits headers and body on raw byte boundaries and passes `Uint8Array` payloads directly to `openpgp.createMessage({ binary })` and `EmailMessage` `ReadableStream<Uint8Array>`, preserving 8bit non-UTF-8 attachments bit-for-bit.

## Tailored Notes for Your Cloudflare Account

Based on your live Cloudflare DNS and Email Routing inspection:

1. **Keep apex iCloud Mail untouched**: Both `example.com` (`mx01/02.mail.icloud.com`) and `family.example` (`mx01/02.mail.business.icloud.com`) use iCloud Mail on their apex MX records. Do **not** enable apex Email Routing on either domain.
2. **Use a dedicated subdomain**: `cf-bounce.example.com` already has Cloudflare Email MX (`route1/2/3.mx.cloudflare.net`), SPF (`include:_spf.mx.cloudflare.net ~all`), and DKIM (`cf-bounce._domainkey.example.com`) configured. You can use `cf-bounce.example.com` (or add a dedicated subdomain like `pgp.example.com`).
3. **Verify your 5 pending destination addresses**: All five addresses added in Email Routing (`owner@external.example`, `fboniface@unr.edu`, `c.jeffersr@external.example`, `me@example.com`, `owner@family.example`) are currently unverified (`verified: null`). Click the verification link in each inbox before forwarding or sending to them.
4. **Arbitrary external outbound recipients**: Sending via `send_email` to your own verified destination addresses is free on any plan. Sending outbound to arbitrary external recipients requires the **Workers Paid** plan with an onboarded Email Sending domain.

## Quick Start

```bash
npm install
npm run typecheck
npm test
```

### Set Required Secrets

```bash
npx wrangler secret put PGP_PUBLIC_KEY < ./my-public-key.asc
npx wrangler secret put PGP_PRIVATE_KEY < ./my-private-key.asc
# Only if your private key is passphrase-protected:
npx wrangler secret put PGP_PRIVATE_KEY_PASSPHRASE
# Bearer token for POST /send:
npx wrangler secret put OUTBOUND_API_TOKEN
```

### Optional: Multi-Alias KV Routing & WKD Cache

```bash
npx wrangler kv namespace create PGP_ROUTING_KV
```

Uncomment `kv_namespaces` in `wrangler.jsonc` with the returned ID. To add a per-alias route:

```bash
npx wrangler kv key put --binding PGP_ROUTING_KV \
  "route:inbox@cf-bounce.example.com" \
  '{"destination":"me@example.com","publicKeyArmored":"-----BEGIN PGP PUBLIC KEY BLOCK-----\n...","protectSubject":true}'
```

### Deploy & Bind Email Routing

```bash
npx wrangler deploy
```

Then in Cloudflare Dashboard (**Compute > Email Service > Email Routing > Routing Rules**), point your chosen subdomain address (or catch-all on that subdomain) to **Send to a Worker -> `pgp-email-router`**.

### Example Outbound API Call (`POST /send`)

```bash
curl -X POST https://pgp-email-router.<your-subdomain>.workers.dev/send \
  -H "Authorization: Bearer $OUTBOUND_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "to": "recipient@example.com",
    "subject": "Hello over WKD PGP",
    "text": "Signed and automatically encrypted if WKD key exists.",
    "protectSubject": true
  }'
```
