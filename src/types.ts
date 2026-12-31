export interface Env {
  /** Cloudflare Email Service send_email binding */
  EMAIL: SendEmail;
  /** Optional KV namespace for per-recipient routing configs and WKD key caching */
  PGP_ROUTING_KV?: KVNamespace;

  /** Default recipient's ASCII-armored OpenPGP public key (for inbound encryption & WKD serving) */
  PGP_PUBLIC_KEY: string;
  /** Sender's ASCII-armored OpenPGP private key (for outbound signing) */
  PGP_PRIVATE_KEY?: string;
  /** Optional passphrase for PGP_PRIVATE_KEY */
  PGP_PRIVATE_KEY_PASSPHRASE?: string;
  /** Bearer token protecting POST /send outbound relay API */
  OUTBOUND_API_TOKEN?: string;

  /** Domain used for relay Message-IDs, WKD serving, and outbound From */
  RELAY_DOMAIN: string;
  /** Envelope and MIME From address belonging to an onboarded/routed Cloudflare domain */
  RELAY_FROM: string;
  /** Fallback verified destination address for inbound mail */
  DEFAULT_DESTINATION: string;
  /** When "true", moves real Subject/From/To into encrypted inner headers (Memory Hole) */
  PROTECT_SUBJECT?: string;
  /** Max inbound raw size in bytes before rejection (~18 MiB keeps armored output under 25 MiB) */
  MAX_RAW_BYTES?: string;
  /** When "true", outbound POST /send fails closed (HTTP 422) if no WKD/override key is found */
  OUTBOUND_REQUIRE_ENCRYPTION?: string;
  /** Cache TTL in seconds for WKD lookups stored in KV */
  WKD_CACHE_TTL_SECONDS?: string;
  /** Comma-separated list of authorized sender addresses for email-triggered outbound relay */
  ALLOWED_OUTBOUND_SENDERS?: string;
}

export interface RecipientRouteConfig {
  destination: string;
  publicKeyArmored: string;
  protectSubject?: boolean;
  passThroughEncrypted?: boolean;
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
