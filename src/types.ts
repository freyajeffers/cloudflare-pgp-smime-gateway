export type InboundMode =
  | "decrypt_to_plaintext"
  | "retain_encryption"
  | "reencrypt_smime";

export type CryptoProtocol = "pgp" | "smime";

export type OutboundProtocolPreference = "auto" | "pgp" | "smime";

export type ReplyAddressStyle = "auto" | "short_token" | "encoded_out";

export type SmimeCipher = "AES-CBC" | "AES-GCM";

export type KeyDiscoveryMethod =
  | "kv_override"
  | "kv_cache"
  | "advanced"
  | "direct"
  | "dane"
  | "keys_openpgp_org"
  | "mailvelope"
  | "proton_hkp"
  | "ubuntu_hkp"
  | "autocrypt_cache"
  | "smime_kv_cache"
  | "dane_smimea";

export interface RelayDomainConfig {
  /** Default From address for this relay domain (e.g. me@pgp.family.example) */
  relayFrom: string;
  /** Target domain for dynamic inbound forwarding (e.g. family.example) */
  inboundTargetDomain?: string;
  /** Fallback destination inbox for this relay domain (e.g. owner@family.example) */
  defaultDestination: string;
  /** Optional comma-separated or array list of allowed outbound senders for this domain */
  allowedSenders?: string[];
}

export interface CorrespondentPolicy {
  outboundProtocol?: OutboundProtocolPreference;
  requireEncryption?: boolean;
  protectSubject?: boolean;
  injectBanner?: boolean;
  verifySender?: boolean;
  /** Optional RSA padding override for legacy S/MIME gateways ("RSA-OAEP" default, or "RSAES-PKCS1-v1_5") */
  smimeRsaPadding?: "RSA-OAEP" | "RSAES-PKCS1-v1_5";
}

export interface ReplyTokenRecord {
  targetTo: string;
  senderDisplayName?: string;
  /** Protocol used by the external correspondent so replies auto-match ("pgp" | "smime") */
  preferredProtocol?: CryptoProtocol;
  /** Mailbox owner base address for multi-user token scoping */
  ownerRoute?: string;
  /** Preserved +tag alias (e.g. me+bank@pgp.example.com) so replies keep originating from it */
  recipientAlias?: string;
  /** Relay domain this token belongs to (for multi-domain setups) */
  relayDomain?: string;
  /** Group CC peers from encrypted inbound thread so Apple Mail Reply stays encrypted to the full group */
  groupCc?: string[];
  originalMessageId?: string;
  originalReferences?: string;
  subject?: string;
  updatedAt: string;
}

export interface TofuRecord {
  protocol: CryptoProtocol;
  fingerprint: string;
  firstSeenAt: string;
  lastSeenAt: string;
  source?: string;
}

export interface TofuDriftInfo {
  previousFingerprint: string;
  previousSeenAt: string;
  previousSource?: string;
}

export interface Env {
  /** Optional KV namespace for per-recipient routing configs, policies, short reply tokens, S/MIME cert cache, TOFU, and key caching */
  PGP_ROUTING_KV?: KVNamespace;

  /** Resend API key (used as SMTP password for smtp.resend.com:465) */
  RESEND_API_KEY: string;
  /** Optional Resend Webhook Signing Secret (`whsec_...`) for POST /webhooks/resend Svix HMAC verification */
  RESEND_WEBHOOK_SECRET?: string;
  /** Optional custom Resend SMTP host (defaults to smtp.resend.com) */
  RESEND_SMTP_HOST?: string;
  /** Optional custom Resend SMTP port (defaults to 465 implicit TLS) */
  RESEND_SMTP_PORT?: string;

  /** Default user's ASCII-armored OpenPGP public key (for WKD serving, key-card page, Autocrypt, and retain_encryption mode) */
  PGP_PUBLIC_KEY: string;
  /** Default user's ASCII-armored OpenPGP private key (for inbound decryption AND outbound signing) */
  PGP_PRIVATE_KEY: string;
  /** Optional passphrase for PGP_PRIVATE_KEY */
  PGP_PRIVATE_KEY_PASSPHRASE?: string;
  /** Optional previous OpenPGP private key tried on inbound decryption mismatch for zero-downtime key rotation */
  PGP_PRIVATE_KEY_PREV?: string;
  /** Optional passphrase for PGP_PRIVATE_KEY_PREV */
  PGP_PRIVATE_KEY_PREV_PASSPHRASE?: string;

  /** Optional S/MIME X.509 certificate PEM (leaf cert first, followed by optional intermediate chain certs) */
  SMIME_CERT_PEM?: string;
  /** Optional S/MIME PKCS#8 private key PEM (-----BEGIN PRIVATE KEY-----) */
  SMIME_PRIVATE_KEY_PEM?: string;
  /** Optional previous S/MIME certificate PEM for zero-downtime cert rotation */
  SMIME_CERT_PEM_PREV?: string;
  /** Optional previous S/MIME PKCS#8 private key PEM tried on inbound S/MIME decryption mismatch */
  SMIME_PRIVATE_KEY_PEM_PREV?: string;
  /** Optional trusted CA certificate bundle PEM for strict S/MIME chain validation */
  SMIME_TRUSTED_CA_PEM?: string;
  /** Optional S/MIME cipher for reencrypt_smime mode ("AES-CBC" default for max compatibility, or "AES-GCM") */
  SMIME_REENCRYPT_CIPHER?: SmimeCipher;
  /** Optional default RSA padding for outbound S/MIME encryption ("RSA-OAEP" default, or "RSAES-PKCS1-v1_5") */
  SMIME_RSA_PADDING?: "RSA-OAEP" | "RSAES-PKCS1-v1_5";

  /** Optional Bearer token protecting POST /send, /admin/kv, and authenticated GET /health diagnostics */
  OUTBOUND_API_TOKEN?: string;

  /** Primary domain/subdomain routed to this Email Worker (e.g. pgp.example.com) */
  RELAY_DOMAIN: string;
  /** Primary envelope and MIME From address on a domain verified in Resend (e.g. me@pgp.example.com) */
  RELAY_FROM: string;
  /** Optional JSON map of multiple relay domains (`Record<string, RelayDomainConfig>`) served by this single Worker */
  RELAY_DOMAINS_JSON?: string;
  /** Target domain for dynamic inbound forwarding (e.g. example.com) */
  INBOUND_TARGET_DOMAIN?: string;
  /** Fallback destination address for inbound mail (e.g. me@example.com) */
  DEFAULT_DESTINATION: string;
  /** Default inbound behavior: "decrypt_to_plaintext" (default), "retain_encryption", or "reencrypt_smime" */
  INBOUND_MODE?: InboundMode;
  /**
   * Outbound encryption/signing protocol selection:
   *   - "auto" (default): matches correspondent's protocol (S/MIME if replying to S/MIME or S/MIME cert found, else OpenPGP)
   *   - "pgp": always prefer OpenPGP (RFC 3156)
   *   - "smime": always prefer S/MIME (RFC 8551)
   */
  OUTBOUND_PROTOCOL?: OutboundProtocolPreference;
  /**
   * Protocol used for signed-only fallback when no recipient encryption key/cert is discovered
   * and OUTBOUND_REQUIRE_ENCRYPTION="false": "smime" (native in Apple Mail/Outlook/Gmail) or "pgp" (default: "pgp")
   */
  OUTBOUND_SIGNED_FALLBACK_PROTOCOL?: CryptoProtocol;
  /** When "true" (default), injects a visible PGP/S/MIME verification banner into decrypted/verified text & HTML bodies */
  INJECT_VERIFICATION_BANNER?: string;
  /** When "true" (default), rewrites inbound From/Reply-To so hitting Reply in Apple Mail auto-routes outbound */
  REWRITE_REPLY_ADDRESS?: string;
  /** Reply address format: "auto" (default), "short_token", or "encoded_out" */
  REPLY_ADDRESS_STYLE?: ReplyAddressStyle;
  /** TTL in seconds for short KV reply tokens (default: 7776000 = 90 days) */
  REPLY_TOKEN_TTL_SECONDS?: string;
  /** When "true", hides outer Subject on encrypted mail via Protected Headers */
  PROTECT_SUBJECT?: string;
  /** Max inbound raw size in bytes before rejection (~18 MiB keeps armored/base64 output under 25 MiB) */
  MAX_RAW_BYTES?: string;
  /** Max outbound wire payload size in bytes before Resend SMTPS transmission (default: 25 MiB) */
  MAX_OUTBOUND_WIRE_BYTES?: string;
  /** Max inbound decrypted relay payload size in bytes for iCloud Mail 20 MB headroom (default: 19 MiB) */
  MAX_INBOUND_RELAY_BYTES?: string;
  /** When "true", outbound relay fails closed if no public key/cert is found via any discovery method */
  OUTBOUND_REQUIRE_ENCRYPTION?: string;
  /** Cache TTL in seconds for discovered public keys stored in KV */
  WKD_CACHE_TTL_SECONDS?: string;
  /** Short TTL in seconds for negative key/cert discovery caching (default: 900s PGP, 1800s S/MIME) */
  NEGATIVE_CACHE_TTL_SECONDS?: string;
  /** When "true" (default), emits RFC Autocrypt Level 1 header on outbound OpenPGP mail */
  EMIT_AUTOCRYPT_HEADER?: string;
  /** When "true" (default), emits Autocrypt-Gossip headers inside encrypted group mail */
  EMIT_AUTOCRYPT_GOSSIP?: string;
  /** When "true" (default), sends a loop-safe metadata-only DSN to DEFAULT_DESTINATION on permanent outbound failures */
  SEND_OWNER_DSN_ON_FAILURE?: string;
  /** Comma-separated OpenPGP key discovery waterfall order */
  KEY_DISCOVERY_ORDER?: string;
  /** When "true" (default), requires DNSSEC AD=true for DANE OPENPGPKEY (RFC 7929) & DANE SMIMEA (RFC 8162) records */
  DANE_REQUIRE_DNSSEC?: string;
  /** Comma-separated list of authorized sender addresses for email-triggered outbound relay */
  ALLOWED_OUTBOUND_SENDERS?: string;
  /** When "true" (default), requires dmarc=pass (or spf=pass + dkim=pass) on outbound email triggers */
  REQUIRE_OUTBOUND_AUTH?: string;
  /** Optional dynamic secret bindings for multi-user onboarding (e.g. MEMBER_PGP_PRIVATE_KEY) */
  [dynamicSecret: string]: unknown;
}

export interface RecipientRouteConfig {
  /** Destination inbox on your domain (e.g. me@example.com or member@family.example) */
  destination: string;
  /** Outbound From address for this user (e.g. member@pgp.family.example) */
  relayFrom?: string;
  /** Preserve +tag subaddresses when forwarding to destination (default: true) */
  preserveSubaddress?: boolean;
  /** Override global INBOUND_MODE per recipient ("decrypt_to_plaintext" | "retain_encryption" | "reencrypt_smime") */
  inboundMode?: InboundMode;
  /** Optional per-recipient armored public key (for WKD serving & retain_encryption mode) */
  publicKeyArmored?: string;
  /** Optional per-recipient armored private key (prefer privateKeySecret for Wrangler Secrets hygiene) */
  privateKeyArmored?: string;
  /** Optional Wrangler Secret name holding this user's OpenPGP private key (e.g. "MEMBER_PGP_PRIVATE_KEY") */
  privateKeySecret?: string;
  /** Optional passphrase or Wrangler Secret name for per-recipient private key */
  privateKeyPassphrase?: string;
  /** Alias for privateKeyPassphrase when pointing to a Wrangler secret name (e.g. MEMBER_PGP_PASSPHRASE) */
  passphraseSecret?: string;
  /** Optional Wrangler secret name for previous OpenPGP private key during per-user key rotation */
  privateKeyPrevSecret?: string;
  /** Optional Wrangler secret name for previous OpenPGP private key passphrase */
  passphrasePrevSecret?: string;
  /** Optional Wrangler secret name for previous S/MIME PKCS#8 private key during per-user cert rotation */
  smimePrivateKeyPrevSecret?: string;
  /** Optional previous S/MIME certificate PEM for per-user cert rotation */
  smimeCertPemPrev?: string;
  /** Optional per-recipient S/MIME certificate PEM */
  smimeCertPem?: string;
  /** Optional per-recipient S/MIME private key PEM (prefer smimePrivateKeySecret) */
  smimePrivateKeyPem?: string;
  /** Optional Wrangler Secret name holding this user's S/MIME private key PEM (e.g. "MEMBER_SMIME_PRIVATE_KEY_PEM") */
  smimePrivateKeySecret?: string;
  /** Optional list of authorized outbound sender addresses for this user */
  allowedSenders?: string[];
  /** Override PROTECT_SUBJECT per recipient when retain_encryption encrypts plaintext mail */
  protectSubject?: boolean;
  /** Override INJECT_VERIFICATION_BANNER per recipient */
  injectBanner?: boolean;
  /** Override REWRITE_REPLY_ADDRESS per recipient */
  rewriteReplyAddress?: boolean;
  /** Whether to verify sender signatures via key/cert discovery (defaults to true) */
  verifySender?: boolean;
}

export interface WkdLookupResult {
  status: "found" | "not_found" | "error";
  method?: KeyDiscoveryMethod;
  url?: string;
  publicKeyBytes?: Uint8Array;
  error?: string;
}

export interface SignatureVerificationResult {
  status: "valid" | "invalid" | "no_key" | "unsigned" | "error";
  fingerprint?: string;
  signerEmail?: string;
  wkdMethod?: string;
  detail?: string;
  /** Populated when a verified sender's key/certificate fingerprint changed compared to TOFU KV history */
  tofuDrift?: TofuDriftInfo;
}

export interface InboundProcessResult {
  decrypted: boolean;
  protocol?: CryptoProtocol;
  mode:
    | "pgpmime_decrypted"
    | "inline_decrypted"
    | "signed_plaintext"
    | "unsigned_plaintext"
    | "smime_decrypted"
    | "smime_signed_plaintext"
    | "passthrough";
  verification: SignatureVerificationResult;
  /** Decrypted binary-safe MIME entity (headers + body) when decrypted=true or clear-signed */
  plaintextEntityBytes?: Uint8Array;
  /** Restored Protected Subject header if present inside the decrypted MIME payload */
  restoredSubject?: string;
}

export interface OutboundAttachmentInput {
  filename: string;
  contentType: string;
  /** Base64-encoded binary content */
  contentBase64: string;
  disposition?: "attachment" | "inline";
  /** Optional Content-ID (without angle brackets) for inline multipart/related HTML images */
  contentId?: string;
}

export interface OutboundSendRequest {
  from?: string;
  /** Single recipient or array of recipients (group threads) */
  to: string | string[];
  /** Optional Cc recipient or array of Cc recipients (encrypted per recipient) */
  cc?: string | string[];
  /** Optional explicit Message-ID to share across per-recipient copies of a group thread */
  messageId?: string;
  subject: string;
  text?: string;
  html?: string;
  attachments?: OutboundAttachmentInput[];
  /** Optional raw RFC 5322 MIME entity (base64) to sign/encrypt directly (binary-safe) */
  rawMimeEntityBase64?: string;
  /** In-process binary MIME entity bytes (avoids UTF-16 base64 string duplication in 128 MB Workers isolates) */
  rawMimeEntityBytes?: Uint8Array;
  /** Optional caller-supplied armored OpenPGP public key to bypass key discovery */
  recipientPublicKeyArmored?: string;
  /** Optional caller-supplied X.509 S/MIME certificate PEM to bypass DANE SMIMEA/KV discovery */
  recipientSmimeCertPem?: string;
  /** Force "pgp", "smime", or "auto" for this message */
  protocol?: OutboundProtocolPreference;
  /** Defaults to true when PGP_PRIVATE_KEY or SMIME_PRIVATE_KEY_PEM is configured */
  sign?: boolean;
  /** Defaults to true (attempts multi-source key/cert discovery) */
  encrypt?: boolean;
  /** Overrides OUTBOUND_REQUIRE_ENCRYPTION env var */
  requireEncryption?: boolean;
  /** Overrides PROTECT_SUBJECT env var */
  protectSubject?: boolean;
  inReplyTo?: string;
  references?: string;
  replyTo?: string;
  /** Internal: optional resolved per-user signing identity for household multi-user sends */
  senderIdentity?: {
    pgpPublicKeyArmored?: string;
    pgpPrivateKeyArmored?: string;
    pgpPrivateKeyPassphrase?: string;
    smimeCertPem?: string;
    smimePrivateKeyPem?: string;
  };
}
