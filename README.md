# Cloudflare Workers Bidirectional PGP Email Gateway (Resend SMTPS + WKD)

A bidirectional Cloudflare Email Routing Worker using **OpenPGP.js** (WebCrypto), **Resend SMTPS (`smtp.resend.com:465`)** via native `cloudflare:sockets`, **WKD (Web Key Directory)** key discovery + self-hosted WKD server, and **binary-safe `Uint8Array`** 8bit MIME handling.

## How It Works

### 1. Outbound (Plaintext Email -> Sign + WKD Encrypt -> Arbitrary Recipient via Resend)
Send a normal plaintext email from any mail client (Apple Mail, iCloud Mail, Gmail, etc.) to:

```text
out+<recipient-local>=<recipient-domain>@cf-bounce.example.com
```

For example, emailing `out+alice=example.com@cf-bounce.example.com` will:
1. Verify your sender address is in `ALLOWED_OUTBOUND_SENDERS` **and** passed DMARC (or SPF+DKIM) in `Authentication-Results` (`REQUIRE_OUTBOUND_AUTH="true"`).
2. Discover `alice@example.com`'s OpenPGP public key via **WKD** (Advanced then Direct method, cached in KV).
3. Sign with your `PGP_PRIVATE_KEY` and encrypt to Alice's WKD key in **RFC 3156 `multipart/encrypted`** format (or send RFC 3156 `multipart/signed` if Alice has no WKD key and `OUTBOUND_REQUIRE_ENCRYPTION="false"`).
4. Deliver the raw RFC 5322 PGP/MIME message to `alice@example.com` over **Resend SMTPS (`smtp.resend.com:465`)** using `cloudflare:sockets` (Resend's HTTP `/emails` API does not support custom raw `multipart/encrypted` MIME, whereas Resend SMTPS does—and works on the Workers Free plan!).

You can also trigger outbound relay by emailing `outbound@cf-bounce.example.com` with an `X-PGP-Target-To: alice@example.com` header, or via the optional Bearer-authenticated `POST /send` HTTP API.

### 2. Inbound (Signed/Encrypted Email -> Verify + Decrypt OR Retain Encryption -> Your Domain)
External senders email `<user>@cf-bounce.example.com` (mapped dynamically to `<user>@example.com` via `INBOUND_TARGET_DOMAIN`, or overridden per-address in `PGP_ROUTING_KV`).

Two inbound modes are supported globally (`INBOUND_MODE` in `wrangler.jsonc`) or per-recipient in KV (`inboundMode`):

- **`decrypt_to_plaintext` (default)**:
  - Verifies the sender's PGP signature (combined packet, nested `multipart/signed`, or inline cleartext) using their **WKD** public key.
  - Decrypts `multipart/encrypted` or inline `-----BEGIN PGP MESSAGE-----` with your `PGP_PRIVATE_KEY` using binary-safe `Uint8Array` processing (8bit attachments survive bit-for-bit intact, and Protected `Subject` headers are restored).
  - Forwards the decrypted **plaintext** message to your inbox on `example.com` via Resend SMTPS with `X-PGP-Decrypted: true`, `X-PGP-Signature-Status`, and `X-PGP-Signer-Fingerprint`.
  - Already-plaintext mail (signed or unsigned) is forwarded directly via `message.forward()` with `X-PGP-Signature-Status` attached.
- **`retain_encryption` (optional)**:
  - Passes already-encrypted mail straight through via `message.forward()` untouched (`X-PGP-Decrypted: false`).
  - Encrypts plaintext inbound mail to your `PGP_PUBLIC_KEY` and delivers it encrypted via Resend SMTPS.

### 3. Built-in WKD Server (`GET /.well-known/openpgpkey/...`)
Serves your binary OpenPGP public key on both Direct and Advanced WKD paths plus `/policy` with CORS enabled so external mail clients can auto-discover your key.

## Tailored Notes for Your Cloudflare Account

- **Apex iCloud Mail stays untouched**: Both `example.com` and `family.example` run iCloud Mail on their apex MX records. Route this Worker on `cf-bounce.example.com` (already configured with Cloudflare Email MX/SPF/DKIM) or another dedicated subdomain.
- **Verify your Resend domain**: Make sure the `RELAY_FROM` domain (e.g., `cf-bounce.example.com` or a Resend-verified subdomain) is verified in Resend so Resend SMTPS accepts `MAIL FROM`.
- **Verify your 5 pending Cloudflare destination addresses**: Required only for native `message.forward()` paths (plain pass-through and `retain_encryption` pass-through).

## Quick Start

```bash
npm install
npm run typecheck
npm test
```

### Set Required Secrets

```bash
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put PGP_PUBLIC_KEY < ./my-public-key.asc
npx wrangler secret put PGP_PRIVATE_KEY < ./my-private-key.asc
# Only if your private key is passphrase-protected:
npx wrangler secret put PGP_PRIVATE_KEY_PASSPHRASE
# Optional (only if using POST /send HTTP API):
npx wrangler secret put OUTBOUND_API_TOKEN
```

### Optional Per-Recipient `retain_encryption` Override in KV

```bash
npx wrangler kv namespace create PGP_ROUTING_KV
npx wrangler kv key put --binding PGP_ROUTING_KV \
  "route:vault@cf-bounce.example.com" \
  '{"destination":"me@example.com","inboundMode":"retain_encryption","protectSubject":true}'
```

### Deploy

```bash
npx wrangler deploy
```
