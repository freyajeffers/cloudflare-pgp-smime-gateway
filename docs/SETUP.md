# Setup & Deployment Guide

This guide walks through deploying `cloudflare-pgp-smime-gateway` from scratch on your own domain(s) without disturbing your existing apex email provider.

## 1. Prerequisites

- A domain on **Cloudflare DNS** (e.g. `example.com`) with **DNSSEC** enabled if you plan to publish DANE records.
- A **Cloudflare Workers** account (Free or Paid; Paid recommended if you process large attachments with `cpu_ms = 30000`).
- A **Resend** account for outbound SMTPS (`smtp.resend.com:465`) and optional bounce webhooks.
- Local tools: Node.js 22+, `gpg`, `openssl`, `curl`, `jq`, and `python3`.

## 2. DNS & Cloudflare Email Routing

Isolate the gateway on a dedicated subdomain such as `pgp.example.com` so your apex `example.com` MX/SPF/DKIM/DMARC records remain untouched.

| Hostname | Role | Required Records |
| :--- | :--- | :--- |
| `example.com` | Your existing mailbox (iCloud, Google Workspace, Fastmail, etc.) | Leave completely untouched |
| `pgp.example.com` | Inbound Email Routing + Resend DKIM | Cloudflare Email Routing MX + SPF + `resend._domainkey.pgp` TXT (DNS-only) |
| `send.pgp.example.com` | Resend Return-Path / Envelope SPF | Resend MX + TXT SPF (DNS-only) |
| `openpgpkey.pgp.example.com` | Advanced WKD (optional) | Worker Custom Domain route |

### Cloudflare Email Routing Steps

1. Open **Cloudflare Dashboard > Email > Email Routing > Settings > Subdomains** and add `pgp.example.com`.
2. Enable **Subaddressing (plus addressing)** for `pgp.example.com`. This ensures `r+<token>@pgp.example.com` routes to `r@pgp.example.com` and `me+tag@pgp.example.com` routes to `me@pgp.example.com`.
3. Create Email Routing custom address rules sending to your Worker (`pgp-email-router`):
   - `me@pgp.example.com` — inbound encrypted mail
   - `r@pgp.example.com` — short KV reply tokens (`r+<token>@`)
   - `send@pgp.example.com` — outbound compose with leading `To:` / `Cc:` / `Protocol:` directives
   - `out@pgp.example.com` — stateless `out+<local>=<domain>@` fallback
4. In **Resend Dashboard > Domains > Add Domain**, add `pgp.example.com` and keep **Enable Receiving OFF** so Resend never conflicts with Cloudflare's inbound MX records. Add the DNS records Resend provides (`resend._domainkey.pgp` and `send.pgp`).

## 3. Create the Cloudflare KV Namespace

```bash
npx wrangler kv namespace create PGP_ROUTING_KV
```

Record the returned namespace `id` for `vars.KV_NAMESPACE_ID` (GitHub Actions) or `wrangler.toml` (local deploys).

## 4. Generate OpenPGP & Optional S/MIME Keys

### OpenPGP Keypair

Generate a dedicated keypair or add `me@pgp.example.com` as a UID on an existing key, then export minimal ASCII-armored blocks:

```bash
gpg --quick-generate-key "Your Name <me@pgp.example.com>" ed25519 default 2y
KEY_FPR="$(gpg --list-secret-keys --with-colons me@pgp.example.com | awk -F: '/^fpr:/ {print $10; exit}')"
gpg --armor --export-options export-minimal --export "$KEY_FPR" > pgp-public.asc
gpg --armor --export-secret-keys "$KEY_FPR" > pgp-private.asc
```

### Optional S/MIME Certificate

Request a Mailbox Validated S/MIME certificate for `me@pgp.example.com` from a publicly trusted CA (such as Actalis, WISeKey, Sectigo, or DigiCert). Export the leaf cert (`smime-cert.pem`), private key (`smime-key.pem`), and intermediate CA chain (`smime-chain.pem`) in PEM format.

## 5. Automated Deployment via GitHub Actions

Configure your repository in **Settings > Secrets and variables > Actions** (or via the GitHub CLI `gh`):

### Repository Variables (`gh variable set`)

```bash
gh variable set WORKER_NAME --body "pgp-email-router"
gh variable set KV_NAMESPACE_ID --body "<YOUR_KV_NAMESPACE_ID>"
gh variable set RELAY_DOMAIN --body "pgp.example.com"
gh variable set RELAY_FROM --body "me@pgp.example.com"
gh variable set INBOUND_TARGET_DOMAIN --body "example.com"
gh variable set DEFAULT_DESTINATION --body "me@example.com"
gh variable set ALLOWED_OUTBOUND_SENDERS --body "me@example.com"
gh variable set CUSTOM_DOMAINS_JSON --body '["pgp.example.com","openpgpkey.pgp.example.com"]'
```

For multi-domain setups, also set `RELAY_DOMAINS_JSON`:

```bash
gh variable set RELAY_DOMAINS_JSON --body '{"pgp.example.com":{"relayFrom":"me@pgp.example.com","inboundTargetDomain":"example.com","defaultDestination":"me@example.com"},"pgp.family.example":{"relayFrom":"owner@pgp.family.example","inboundTargetDomain":"family.example","defaultDestination":"owner@family.example"}}'
```

### Repository Secrets (`gh secret set`)

```bash
gh secret set CLOUDFLARE_ACCOUNT_ID
gh secret set CLOUDFLARE_API_TOKEN
gh secret set RESEND_API_KEY
gh secret set OUTBOUND_API_TOKEN
gh secret set RESEND_WEBHOOK_SECRET
gh secret set PGP_PASSPHRASE
gh secret set PGP_PUBLIC_KEY < pgp-public.asc
gh secret set PGP_PRIVATE_KEY < pgp-private.asc
```

Optional S/MIME secrets:

```bash
gh secret set SMIME_CERT_PEM < smime-cert.pem
gh secret set SMIME_PRIVATE_KEY_PEM < smime-key.pem
gh secret set SMIME_CHAIN_PEM < smime-chain.pem
```

Push to `main` or run **Actions > Test and Deploy PGP/S/MIME Email Gateway > Run workflow**.

## 6. Resend Bounce Webhooks & DANE Records

1. **Resend Webhook**: In Resend Dashboard (**Webhooks > Add Webhook**), point the endpoint to `https://pgp.example.com/webhooks/resend`, subscribe to `email.bounced`, `email.failed`, `email.suppressed`, and `email.complained`, and store the `whsec_...` signing secret as `RESEND_WEBHOOK_SECRET`.
2. **DANE `OPENPGPKEY` & `SMIMEA`** (optional, requires DNSSEC):
   ```bash
   ./scripts/generate-dane-records.sh me@pgp.example.com "$KEY_FPR" smime-cert.pem
   ```
3. **DNS & Live Smoke Verification**:
   ```bash
   ./scripts/verify-dns.sh pgp.example.com example.com me
   GW_DOMAIN=pgp.example.com OUTBOUND_API_TOKEN="<token>" RESEND_WEBHOOK_SECRET="whsec_..." ./scripts/smoke-test.sh --test-webhook
   ```

## 100% GitHub-Managed Configuration (Multi-Domain, Household Routes & Policies)

Every Worker variable, core secret, per-route private key, and KV route/sender/policy entry can be managed declaratively from **GitHub Settings → Secrets and variables → Actions** without running manual `wrangler` or `curl /admin/kv` commands:

- **`vars.EXTRA_VARS_JSON` (Repository Variable):** Optional JSON object of any additional Worker `[vars]` (for example `{"SMIME_RSA_PADDING":"RSA-OAEP","SEND_OWNER_DSN_ON_FAILURE":"true"}`).
- **`secrets.EXTRA_SECRETS_JSON` (Repository Secret):** Optional JSON object mapping custom Worker secret names to secret values for secondary domains or household members (for example `{"SECOND_DOMAIN_SMIME_PRIVATE_KEY_PEM":"-----BEGIN PRIVATE KEY-----\n..."}`). Synced automatically via `wrangler secret bulk`.
- **`vars.KV_ROUTES_JSON` / `secrets.KV_BOOTSTRAP_JSON`:** Optional JSON objects mapping allowed KV keys (`route:*`, `sender:*`, `policy:*`, `wkd:*`, `smime:*`) to string or JSON object values. Merged (`KV_BOOTSTRAP_JSON` overrides `KV_ROUTES_JSON` on key collision) and synced automatically via `wrangler kv bulk put`.

Example `secrets.KV_BOOTSTRAP_JSON`:

```json
{
  "route:alice@pgp.second.example": {
    "destination": "alice@second.example",
    "relayFrom": "alice@pgp.second.example",
    "inboundMode": "reencrypt_smime",
    "smimeCertPem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "smimePrivateKeySecret": "SECOND_DOMAIN_SMIME_PRIVATE_KEY_PEM"
  },
  "sender:alice@second.example": "route:alice@pgp.second.example"
}
```

## Helper Scripts (`scripts/`)

All key-lifecycle, secret-upload, DANE-publishing, and rotation scripts are generalized and accept CLI flags with zero hard-coded personal values:

| Script | Purpose | Example |
| :--- | :--- | :--- |
| `scripts/keygen.sh` | Generates an on-device Ed25519/Cv25519 OpenPGP keypair (covering 1+ relay addresses) and RSA-3072 PKCS#8 S/MIME keys + CSRs. Pass `--tpm` on Linux (`/dev/tpmrm0`) to move the OpenPGP Master `[C]` key into your TPM 2.0 (`keytotpm`), export only `[S]`+`[E]` subkeys for the Worker, and seed S/MIME keygen from TPM TRNG. | `./scripts/keygen.sh --name "Alex Doe" --email me@pgp.example.com --email alex@pgp.second.example --tpm` |
| `scripts/upload-github-secrets.sh` | Verifies S/MIME cert/key pairs, prompts silently for `CLOUDFLARE_API_TOKEN` and `PGP_PRIVATE_KEY_PASSPHRASE`, and uploads core + optional secondary-domain (`EXTRA_SECRETS_JSON`, `KV_BOOTSTRAP_JSON`) secrets to GitHub Actions. | `./scripts/upload-github-secrets.sh --repo owner/repo --primary-email me@pgp.example.com --secondary-email alex@pgp.second.example --secondary-dest alex@second.example` |
| `scripts/publish-dane.sh` | Checks DNSSEC on the target Cloudflare zone, idempotently creates/updates RFC 7929 `OPENPGPKEY` and RFC 8162 `SMIMEA` (`3 0 0`) DNS records via the Cloudflare API, and verifies them via DoH. | `./scripts/publish-dane.sh --zone-id <zone_id> --email me@pgp.example.com --pgp-pub ~/pgp-gateway-keys/pgp-public.asc --smime-cert ~/pgp-gateway-keys/smime-me-pgp.example.com-cert.pem` |
| `scripts/rotate-keys.sh` | Zero-downtime key rotation: archives current keys, moves active keys to `*_PREV` GitHub Secrets (including optional secondary-route `*_PREV` fields), and uploads renewed keys from `<dir>/renewed/`. | `./scripts/rotate-keys.sh --repo owner/repo --primary-email me@pgp.example.com` |
