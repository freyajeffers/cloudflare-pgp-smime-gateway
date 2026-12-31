export type InboundMode = "decrypt_to_plaintext" | "retain_encryption";

export interface Env {
  /** Optional KV namespace for per-recipient routing configs and WKD key caching */
  PGP_ROUTING_KV?: KVNamespace;

  /** Resend API key (used as SMTP password for smtp.resend.com:465) */
  RESEND_API_KEY: string;
  /** Optional custom Resend SMTP host (defaults to smtp.resend.com) */
  RESEND_SMTP_HOST?: string;
  /** Optional custom Resend SMTP port (defaults to 465 implicit TLS) */
  RESEND_SMTP_PORT?: string;

  /** Default user's ASCII-armored OpenPGP public key (for WKD serving and retain_encryption mode) */
  PGP_PUBLIC_KEY: string;
  /** Default user's ASCII-armored OpenPGP private key (for inbound decryption AND outbound signing) */
  PGP_PRIVATE_KEY: string;
  /** Optional passphrase for PGP_PRIVATE_KEY */
  PGP_PRIVATE_KEY_PASSPHRASE?: string;
  /** Optional Bearer token protecting POST /send outbound HTTP API */
  OUTBOUND_API_TOKEN?: string;

  /** Domain/subdomain routed to this Email Worker (e.g. cf-bounce.example.com) */
  RELAY_DOMAIN: string;
  /** Envelope and MIME From address on a domain verified in Resend */
  RELAY_FROM: string;
  /** Target domain for dynamic inbound forwarding (e.g. example.com) */
  INBOUND_TARGET_DOMAIN?: string;
  /** Fallback destination address for inbound mail */
  DEFAULT_DESTINATION: string;
  /** Default inbound behavior: "decrypt_to_plaintext" (default) or "retain_encryption" */
  INBOUND_MODE?: InboundMode;
  /** When "true", hides outer Subject on encrypted mail via Protected Headers */
  PROTECT_SUBJECT?: string;
  /** Max inbound raw size in bytes before rejection (~18 MiB keeps armored output under 25 MiB) */
  MAX_RAW_BYTES?: string;
  /** When "true", outbound relay fails closed if no WKD/override key is found */
  OUTBOUND_REQUIRE_ENCRYPTION?: string;
  /** Cache TTL in seconds for WKD lookups stored in KV */
  WKD_CACHE_TTL_SECONDS?: string;
  /** Comma-separated list of authorized sender addresses for email-triggered outbound relay */
  ALLOWED_OUTBOUND_SENDERS?: string;
  /** When "true" (default), requires dmarc=pass (or spf=pass + dkim=pass) on outbound email triggers */
  REQUIRE_OUTBOUND_AUTH?: string;
}

export interface RecipientRouteConfig {
  /** Destination inbox on your domain (e.g. me@example.com) */
  destination: string;
  /** Override global INBOUND_MODE per recipient ("decrypt_to_plaintext" | "retain_encryption") */
  inboundMode?: InboundMode;
  /** Optional per-recipient armored public key (for WKD serving & retain_encryption mode) */
  publicKeyArmored?: string;
  /** Optional per-recipient armored private key (overrides env.PGP_PRIVATE_KEY for decryption) */
  privateKeyArmored?: string;
  /** Optional passphrase for per-recipient private key */
  privateKeyPassphrase?: string;
  /** Override PROTECT_SUBJECT per recipient when retain_encryption encrypts plaintext mail */
  protectSubject?: boolean;
  /** Whether to verify sender signatures via WKD (defaults to true) */
  verifySender?: boolean;
}

export interface WkdLookupResult {
  status: "found" | "not_found" | "error";
  method?: "advanced" | "direct" | "kv_cache";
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
}

export interface InboundProcessResult {
  decrypted: boolean;
  mode:
    | "pgpmime_decrypted"
    | "inline_decrypted"
    | "signed_plaintext"
    | "unsigned_plaintext";
  verification: SignatureVerificationResult;
  /** Decrypted binary-safe MIME entity (headers + body) when decrypted=true */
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
}

export interface OutboundSendRequest {
  from?: string;
  to: string;
  subject: string;
  text?: string;
  html?: string;
  attachments?: OutboundAttachmentInput[];
  /** Optional raw RFC 5322 MIME entity (base64) to sign/encrypt directly (binary-safe) */
  rawMimeEntityBase64?: string;
  /** Optional caller-supplied armored public key to bypass WKD lookup */
  recipientPublicKeyArmored?: string;
  /** Defaults to true when PGP_PRIVATE_KEY is configured */
  sign?: boolean;
  /** Defaults to true (attempts WKD lookup) */
  encrypt?: boolean;
  /** Overrides OUTBOUND_REQUIRE_ENCRYPTION env var */
  requireEncryption?: boolean;
  /** Overrides PROTECT_SUBJECT env var */
  protectSubject?: boolean;
  inReplyTo?: string;
  references?: string;
  replyTo?: string;
}
