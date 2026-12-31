# Daily Usage & Administration Guide

## 1. Receiving & Replying to Encrypted Mail

1. Share your gateway address (e.g. `me@pgp.example.com`) with correspondents. External PGP and S/MIME clients auto-discover your public key via WKD (`/.well-known/openpgpkey/`) or DANE.
2. Incoming encrypted messages arrive in your normal inbox (`me@example.com`) with a top verification banner indicating signature validity, protocol (OpenPGP or S/MIME), key fingerprint, and any TOFU key-drift warning.
3. To reply encrypted, simply click **Reply** in Apple Mail, iOS Mail, or any email client. The rewritten `From`/`Reply-To` address (`r+<token>@pgp.example.com`) routes your reply through the Worker, re-encrypts it with the correspondent's key/cert, and preserves thread headers.

## 2. Starting a New Encrypted Thread (`send@`)

Send a normal email from an authorized address in `ALLOWED_OUTBOUND_SENDERS` to `send@pgp.example.com`, putting recipient directives at the top of the message body followed by a blank line:

```text
To: alice@external.example
Cc: bob@external.example
Protocol: auto

Hi Alice,

Here are the details we discussed.
```

Supported directive headers:
- `To:` (required, comma-separated)
- `Cc:` (optional)
- `Protocol:` (`auto`, `pgp`, or `smime`)
- `Encrypt:` (`require` or `optional`)

The Worker strips the directive block before signing and encrypting the message body.

## 3. Stateless Fallback & HTTP API

- **Stateless reply/compose address**: Send to `out+alice=external.example@pgp.example.com` if you don't have a KV token.
- **HTTP `POST /send`**:
  ```bash
  curl -X POST "https://pgp.example.com/send" \
    -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"to":"alice@external.example","subject":"Hello","text":"Encrypted via API."}'
  ```

## 4. Managing Keys, Policies & Multi-User Routes (`/admin/kv`)

Use `scripts/manage-kv.sh` or direct `curl` calls with `Authorization: Bearer ${OUTBOUND_API_TOKEN}`:

```bash
# Pin an OpenPGP public key
curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
  --data-binary @alice.asc \
  "https://pgp.example.com/admin/kv/key/alice@external.example"

# Pin an S/MIME certificate PEM
curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
  --data-binary @bob-smime.pem \
  "https://pgp.example.com/admin/kv/smime-cert/bob@external.example"

# Enforce encryption + protocol policy for a recipient or domain
curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"requireEncryption":true,"protocol":"pgp"}' \
  "https://pgp.example.com/admin/kv/policy/alice@external.example"

# List dead-letter queue (DLQ) entries
curl -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
  "https://pgp.example.com/admin/kv?prefix=__ops:dlq:"
```

### Onboarding Additional Users (Household / Team)

1. Upload per-user secrets to Cloudflare (or via `EXTRA_SECRETS_JSON` in GitHub Secrets), e.g. `MEMBER_PGP_PRIVATE_KEY` and `MEMBER_PGP_PASSPHRASE`.
2. Register the user's route and authorized sender mapping:
   ```bash
   curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"destination":"member@family.example","relayFrom":"member@pgp.family.example","privateKeySecretName":"MEMBER_PGP_PRIVATE_KEY","passphraseSecretName":"MEMBER_PGP_PASSPHRASE","publicKeyArmored":"-----BEGIN PGP PUBLIC KEY BLOCK-----\n..."}' \
     "https://pgp.example.com/admin/kv/route/member@pgp.family.example"

   curl -X PUT -H "Authorization: Bearer ${OUTBOUND_API_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"routeKey":"route:member@pgp.family.example"}' \
     "https://pgp.example.com/admin/kv/sender/member@family.example"
   ```
