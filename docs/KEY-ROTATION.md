# Zero-Downtime Key & Certificate Rotation Runbook

The gateway supports dual-key decryption via `_PREV` secrets so correspondents with cached old keys or certificates never bounce during rotation.

## OpenPGP Key Rotation

1. **Generate the new keypair** and export `pgp-public-new.asc` and `pgp-private-new.asc`.
2. **Stage the current active key into `_PREV` secrets first**:
   ```bash
   gh secret set PGP_PRIVATE_KEY_PREV < pgp-private-old.asc
   gh secret set PGP_PASSPHRASE_PREV <<< "$OLD_PASSPHRASE"
   ```
3. **Promote the new key into primary secrets** and redeploy (or run `wrangler secret put`):
   ```bash
   gh secret set PGP_PUBLIC_KEY < pgp-public-new.asc
   gh secret set PGP_PRIVATE_KEY < pgp-private-new.asc
   gh secret set PGP_PASSPHRASE <<< "$NEW_PASSPHRASE"
   ```
4. **Update WKD & DANE**: WKD updates immediately from `PGP_PUBLIC_KEY`. Regenerate and publish the new DANE `OPENPGPKEY` record with `./scripts/generate-dane-records.sh`.
5. **Verify**: Check `GET /health` (authenticated) to confirm the new key fingerprint and expiration date.
6. **Retire `_PREV` after 14–30 days** once cached keys expire across external senders.

## S/MIME Certificate Rotation

1. **Issue the renewed S/MIME certificate** (`smime-cert-new.pem`, `smime-key-new.pem`, `smime-chain-new.pem`).
2. **Move the expiring keypair into `_PREV` secrets**:
   ```bash
   gh secret set SMIME_CERT_PEM_PREV < smime-cert-old.pem
   gh secret set SMIME_PRIVATE_KEY_PEM_PREV < smime-key-old.pem
   ```
3. **Upload the new primary S/MIME secrets** and deploy:
   ```bash
   gh secret set SMIME_CERT_PEM < smime-cert-new.pem
   gh secret set SMIME_PRIVATE_KEY_PEM < smime-key-new.pem
   gh secret set SMIME_CHAIN_PEM < smime-chain-new.pem
   ```
4. **Update DANE `SMIMEA`** if published, confirm `GET /health` shows the new `notAfter` date, and clear `_PREV` after 14–30 days.
