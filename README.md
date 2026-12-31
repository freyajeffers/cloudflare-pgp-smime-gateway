# Cloudflare Workers Bidirectional OpenPGP & S/MIME Email Gateway

A zero-server, multi-domain **OpenPGP (RFC 3156)** and **S/MIME (RFC 8551)** email encryption gateway built on **Cloudflare Workers**, **Cloudflare Email Routing**, **Cloudflare Workers KV**, and **Resend SMTPS**.

Use any standard mail client—including **Apple Mail on macOS/iOS**, **Thunderbird**, or **Fastmail/Gmail**—without installing PGP plugins or managing private keys on every device. Isolating the gateway on a dedicated subdomain (such as `pgp.example.com`) leaves your apex domain's existing mail provider (iCloud Mail, Google Workspace, Fastmail, etc.) completely untouched.

## Key Features

- **Dual-Protocol Encryption & Signing**: Full inbound and outbound support for **PGP/MIME (RFC 3156)**, inline PGP, and **S/MIME CMS (RFC 8551)** with automatic protocol negotiation (`auto`, `pgp`, or `smime`).
- **Single-Thread Reply UX (`r+<token>@`)**: Inbound encrypted messages arrive with a dark-mode-safe verification banner (`[PGP SIGNATURE VERIFIED]` / `[S/MIME SIGNATURE VERIFIED]`) and a rewritten `From`/`Reply-To` address (`r+<token>@pgp.example.com`). Hitting **Reply** in Apple Mail automatically re-encrypts and re-signs your reply using the sender's protocol and preserves `In-Reply-To`/`References` threading.
- **Native Compose Directives (`send@`)**: Start new encrypted threads from any mail client by emailing `send@pgp.example.com` with leading `To:`, `Cc:`, and optional `Protocol: pgp|smime|auto` lines.
- **Automatic Key & Certificate Discovery**: Parallel discovery across **WKD (Direct & Advanced)**, **DANE `OPENPGPKEY` (RFC 7929)** and **`SMIMEA` (RFC 8162)** with DNSSEC `AD=true` enforcement, **keys.openpgp.org**, **Mailvelope**, **Proton HKP**, **Ubuntu HKP**, and **Autocrypt** headers.
- **Multi-Domain & Household Multi-User Support**: Serve multiple relay subdomains (e.g. `pgp.example.com` and `pgp.family.example`) and onboard additional users via `/admin/kv/route/*` and `/admin/kv/sender/*` from a single Worker deployment.
- **Operational Hardening**: Constant-time Bearer auth, TOFU key-drift warnings, 48-hour Svix-signed Resend bounce webhook deduplication (`POST /webhooks/resend`), metadata-only KV dead-letter queue (`__ops:dlq:*`), weekly cron expiration alerts, and zero-downtime `_PREV` key rotation.
- **Zero Hard-Coded Personal Config**: Every domain, email address, KV namespace ID, and secret is driven by environment variables, GitHub Actions Repository Variables, and Cloudflare Worker Secrets.

## Architecture

```text
INBOUND (External Sender -> Your Mail Client)
  External Sender (PGP/MIME or S/MIME)
    -> Cloudflare Email Routing (me@pgp.example.com)
    -> Cloudflare Worker (src/index.ts)
         1. Verifies OpenPGP or S/MIME signature + checks TOFU key drift
         2. Decrypts payload (or re-encrypts to your S/MIME cert / retains encryption)
         3. Injects verification status banner into text/plain & text/html
         4. Stores 90-day reply token in KV (r+<token>@pgp.example.com)
         5. Relays via Resend SMTPS (smtp.resend.com:465) to your normal inbox (me@example.com)

OUTBOUND (Your Mail Client -> External Recipient)
  Your Mail Client (From: me@example.com)
    -> Reply to r+<token>@pgp.example.com   (existing thread, auto-matched protocol)
    -> Compose to send@pgp.example.com      (new thread with To:/Cc:/Protocol: directives)
    -> Fallback to out+<local>=<domain>@pgp.example.com or HTTP POST /send
    -> Cloudflare Worker (src/index.ts)
         1. Authenticates sender against ALLOWED_OUTBOUND_SENDERS (+ DKIM/SPF checks)
         2. Discovers recipient key/cert (KV pin -> WKD / DANE / HKP / Autocrypt)
         3. Signs & encrypts (PGP/MIME or S/MIME)
         4. Delivers via Resend SMTPS as me@pgp.example.com
```

## Quick Start

1. **Fork or clone this repository** and install dependencies:
   ```bash
   git clone https://github.com/ownerjeffers/cloudflare-pgp-smime-gateway.git
   cd cloudflare-pgp-smime-gateway
   npm ci
   npm run typecheck
   npm test
   ```
2. **Follow the full setup walkthrough** in [`docs/SETUP.md`](docs/SETUP.md) to configure:
   - Cloudflare Email Routing on your relay subdomain (with **Subaddressing** enabled)
   - Resend sending domain (`pgp.example.com`, **Enable Receiving OFF**) and Resend webhook (`/webhooks/resend`)
   - Cloudflare Workers KV namespace (`PGP_ROUTING_KV`)
   - OpenPGP keypair (and optional S/MIME certificate)
3. **Deploy automatically via GitHub Actions** (recommended) or locally with `wrangler.toml`:
   - Configure the GitHub Actions **Repository Variables** and **Repository Secrets** listed below, then push to `main` (or trigger **Actions > Run workflow**).
   - For manual local deploys, copy `wrangler.toml.example` to `wrangler.toml` (gitignored), fill in your values, upload secrets via `npx wrangler secret put`, and run `npx wrangler deploy --config wrangler.toml`.
4. **Verify your live deployment**:
   ```bash
   GW_DOMAIN=pgp.example.com OUTBOUND_API_TOKEN="<token>" ./scripts/smoke-test.sh
   ```

## GitHub Actions Auto-Deploy Configuration

The included [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml) runs `npm run typecheck` and `npm test` on every PR and push, then renders `wrangler.deploy.toml` at deploy time purely from **GitHub Repository Variables** and deploys using **GitHub Repository Secrets**. Nothing personal is ever committed to git.

### Required GitHub Repository Secrets

| Secret | Description |
| :--- | :--- |
| `CLOUDFLARE_API_TOKEN` | Scoped Cloudflare API token (**Workers Scripts: Edit**, **Workers KV Storage: Edit**, **Workers Routes: Edit**) |
| `CLOUDFLARE_ACCOUNT_ID` | Your Cloudflare Account ID |

### Optional Worker Runtime Secrets (Synced Automatically When Set)

Any non-empty secret below is synced via `wrangler secret bulk` on deploy. Leave unset to manage secrets directly in Cloudflare without overwriting them:

| Secret | Description |
| :--- | :--- |
| `PGP_PUBLIC_KEY` | ASCII-armored OpenPGP public key |
| `PGP_PRIVATE_KEY` | ASCII-armored OpenPGP private key |
| `PGP_PASSPHRASE` | Passphrase protecting `PGP_PRIVATE_KEY` |
| `RESEND_API_KEY` | Resend API key (`re_...`, used for SMTPS auth on `smtp.resend.com:465`) |
| `OUTBOUND_API_TOKEN` | Bearer token protecting `POST /send`, `GET /admin/kv*`, and detailed `GET /health` |
| `RESEND_WEBHOOK_SECRET` | Resend Svix signing secret (`whsec_...`) for `POST /webhooks/resend` |
| `SMIME_CERT_PEM` | Optional PEM leaf S/MIME certificate |
| `SMIME_PRIVATE_KEY_PEM` | Optional PEM private key for S/MIME |
| `SMIME_CHAIN_PEM` | Optional PEM intermediate CA chain for S/MIME |
| `PGP_PRIVATE_KEY_PREV` / `PGP_PASSPHRASE_PREV` | Optional previous OpenPGP key during zero-downtime key rotation |
| `SMIME_CERT_PEM_PREV` / `SMIME_PRIVATE_KEY_PEM_PREV` | Optional previous S/MIME keypair during certificate rotation |
| `EXTRA_SECRETS_JSON` | Optional JSON object of additional dynamic per-user secrets (e.g. `{"MEMBER_PGP_PRIVATE_KEY":"..."}`) |

### GitHub Repository Variables (`Settings > Secrets and variables > Actions > Variables`)

| Variable | Required | Example |
| :--- | :---: | :--- |
| `KV_NAMESPACE_ID` | Yes | `0123456789abcdef0123456789abcdef` |
| `RELAY_DOMAIN` | Yes | `pgp.example.com` |
| `RELAY_FROM` | Yes | `me@pgp.example.com` |
| `INBOUND_TARGET_DOMAIN` | Yes | `example.com` |
| `DEFAULT_DESTINATION` | Yes | `me@example.com` |
| `ALLOWED_OUTBOUND_SENDERS` | Yes | `me@example.com,alias@example.com` |
| `CUSTOM_DOMAINS_JSON` | No | `["pgp.example.com","openpgpkey.pgp.example.com"]` |
| `RELAY_DOMAINS_JSON` | No | Multi-domain JSON map (see [`docs/SETUP.md`](docs/SETUP.md)) |
| `WORKER_NAME` | No | `pgp-email-router` (default) |
| `INBOUND_MODE` | No | `decrypt_to_plaintext` (default), `retain_encryption`, or `reencrypt_smime` |
| `OUTBOUND_PROTOCOL` | No | `auto` (default), `pgp`, or `smime` |
| `REQUIRE_OUTBOUND_AUTH` | No | `true` (default) |
| `CRON_SCHEDULE` | No | `0 14 * * 1` (default, weekly Monday 14:00 UTC) |

## HTTP API Endpoints

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Optional Bearer | Public liveness (`{ ok, status }`); authenticated returns version, secret presence, KV health, key expiry, and `recentDlqCount` |
| `GET /.well-known/openpgpkey/*` | Public | Serves Direct and Advanced WKD `policy` and `hu/<zbase32>` binary keys |
| `POST /send` | Bearer `OUTBOUND_API_TOKEN` | Programmatic encrypted/signed outbound email delivery |
| `GET /admin/kv?prefix=<pfx>` | Bearer `OUTBOUND_API_TOKEN` | List KV entries (`key:`, `smime-cert:`, `policy:`, `route:`, `sender:`, `reply:`, `tofu:`, `__ops:dlq:`) |
| `PUT /admin/kv/key/<email>` | Bearer `OUTBOUND_API_TOKEN` | Validate and pin an OpenPGP public key |
| `PUT /admin/kv/smime-cert/<email>` | Bearer `OUTBOUND_API_TOKEN` | Validate and pin an X.509 S/MIME certificate PEM |
| `PUT /admin/kv/policy/<target>` | Bearer `OUTBOUND_API_TOKEN` | Set per-recipient or `@domain` encryption/protocol policy JSON |
| `PUT /admin/kv/route/<email>` | Bearer `OUTBOUND_API_TOKEN` | Onboard an additional user route (`RecipientRouteConfig`) |
| `PUT /admin/kv/sender/<email>` | Bearer `OUTBOUND_API_TOKEN` | Map an outbound sender address to a user route |
| `DELETE /admin/kv/<key>` | Bearer `OUTBOUND_API_TOKEN` | Remove a KV entry |
| `POST /webhooks/resend` | Svix HMAC-SHA256 | Verifies Resend bounce/complaint webhooks, deduplicates for 48h, logs metadata-only DLQ, and notifies owner |

## Documentation

- **[Setup & Deployment Guide (`docs/SETUP.md`)](docs/SETUP.md)**: Complete walkthrough for Cloudflare DNS, Email Routing, Resend SMTPS/Webhooks, DANE/WKD, and GitHub Actions CI/CD.
- **[Daily Usage & Multi-User Guide (`docs/USAGE.md`)](docs/USAGE.md)**: Apple Mail / iOS Mail / Thunderbird workflows, `send@` compose directives, KV administration, and household onboarding.
- **[Zero-Downtime Key Rotation Runbook (`docs/KEY-ROTATION.md`)](docs/KEY-ROTATION.md)**: Rotating OpenPGP keys and S/MIME certificates using `_PREV` secrets without dropping in-flight mail.

## License

MIT — see [`LICENSE`](LICENSE).
