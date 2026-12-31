import * as openpgp from "openpgp";
import {
  base64ToBytes,
  buildInnerMimeEntityBytes,
  buildMultipartEncryptedEmailBytes,
  buildMultipartSignedEntityBytes,
  buildRelayFromHeader,
  buildRewrittenSenderHeader,
  buildStructuredMimeEntityBytes,
  bytesToBase64,
  detectEncryptedKind,
  encodeOutboundReplyAddress,
  extractAndStripComposeDirectives,
  extractAttachedPgpKeysFromMime,
  generateMessageId,
  injectProtectedHeadersIntoMimeEntity,
  stripEchoedVerificationBanner,
  injectVerificationBannerBytes,
  sanitizeHeaderValue,
  splitRawEmailBytes,
  streamToBytes,
  wrapEntityWithRfc5322Headers,
} from "./mime.js";
import {
  decryptAndVerifyInboundEmail,
  encryptBinaryPayload,
  loadPrivateKey,
  signBinaryPayloadDetached,
  verifyInboundSignature,
} from "./pgp.js";
import {
  sendRawEmailViaResendSmtp,
  SmtpError,
  type SmtpSendParams,
} from "./resend.js";
import {
  buildSmimeEnvelopedEmailBytes,
  buildSmimeMultipartSignedEntityBytes,
  certSupportsEncryption,
  certToDer,
  decryptAndVerifyInboundSmime,
  detectSmimeKind,
  discoverSmimeCertificate,
  encryptSmimeEnveloped,
  extractCertificateEmails,
  getCachedSmimeIdentity,
  getCachedTrustedCaCerts,
  getCertificateThumbprintSha256,
  isCertificateCurrentlyValid,
  parsePemCertificates,
  parsePkcs8PrivateKeyPem,
  signSmimeDetached,
} from "./smime.js";
import {
  buildInboundThreadHeaders,
  buildOutboundThreadHeaders,
  computeShortReplyToken,
  encodeShortReplyAddress,
  loadReplyTokenRecord,
  saveReplyTokenRecord,
} from "./threading.js";
import type {
  CorrespondentPolicy,
  Env,
  InboundMode,
  OutboundSendRequest,
  RecipientRouteConfig,
  RelayDomainConfig,
  ReplyTokenRecord,
  TofuRecord,
} from "./types.js";
import {
  buildAutocryptGossipHeader,
  buildOutboundAutocryptHeader,
  cacheAutocryptKeyFromHeaders,
  computeWkdHash,
  discoverPublicKeyViaWkd,
  getCachedPublicKeyInfo,
  handleWkdServerRequest,
  parseDiscoveryOrder,
  parseEmailAddress,
} from "./wkd.js";

const DEFAULT_MAX_RAW_BYTES = 18 * 1024 * 1024;
const DEFAULT_MAX_OUTBOUND_WIRE_BYTES = 25 * 1024 * 1024;
const DEFAULT_MAX_INBOUND_RELAY_BYTES = 19 * 1024 * 1024;
const RELAY_LOOP_HEADER = "X-PGP-Relay";
const DSN_LOOP_HEADER = "X-PGP-Gateway-DSN";

async function sha256Hex(input: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input)),
  );
  let out = "";
  for (let i = 0; i < digest.length; i++) {
    out += digest[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function recordMetadataDlq(
  kv: KVNamespace | undefined,
  meta: {
    direction: "inbound" | "outbound";
    protocol: string;
    errorCode: string;
    messageId?: string | null;
  },
): Promise<void> {
  if (!kv) return;
  const hash = (await sha256Hex(meta.messageId || crypto.randomUUID())).slice(0, 12);
  const ts = Date.now();
  await kv
    .put(
      `__ops:dlq:${ts}:${hash}`,
      JSON.stringify({
        ts: new Date(ts).toISOString(),
        direction: meta.direction,
        protocol: meta.protocol,
        errorCode: meta.errorCode,
        msgIdHash: hash,
      }),
      { expirationTtl: 1209600 }, // 14 days, metadata-only (zero message bodies)
    )
    .catch(() => {});
}

const ALLOWED_ROUTE_SECRET_PATTERN = /^(?:[A-Z0-9]{1,24}_)?(?:PGP|SMIME)_[A-Z0-9_]{2,64}$/;
const RESERVED_CORE_SECRET_NAMES = new Set([
  "OUTBOUND_API_TOKEN",
  "RESEND_API_KEY",
  "RESEND_WEBHOOK_SECRET",
  "PGP_PRIVATE_KEY",
  "PGP_PRIVATE_KEY_PASSPHRASE",
  "PGP_PRIVATE_KEY_PREV",
  "PGP_PRIVATE_KEY_PREV_PASSPHRASE",
  "SMIME_PRIVATE_KEY_PEM",
  "SMIME_PRIVATE_KEY_PEM_PREV",
]);

function isAllowedRouteSecretName(secretName?: string): boolean {
  if (!secretName) return false;
  return (
    ALLOWED_ROUTE_SECRET_PATTERN.test(secretName) &&
    !RESERVED_CORE_SECRET_NAMES.has(secretName)
  );
}

function getEnvStringSecret(env: Env, secretName?: string): string | undefined {
  if (!isAllowedRouteSecretName(secretName)) return undefined;
  const val = env[secretName!];
  return typeof val === "string" && val.length > 0 ? val : undefined;
}

function getAllRelayDomains(env: Env): string[] {
  const domains = new Set<string>();
  if (env.RELAY_DOMAIN) domains.add(env.RELAY_DOMAIN.trim().toLowerCase());
  if (env.RELAY_DOMAINS_JSON) {
    try {
      const map = JSON.parse(env.RELAY_DOMAINS_JSON) as Record<string, RelayDomainConfig>;
      for (const k of Object.keys(map)) {
        const clean = k.trim().toLowerCase();
        if (clean) domains.add(clean);
      }
    } catch {
      // Ignore malformed RELAY_DOMAINS_JSON
    }
  }
  return Array.from(domains);
}

async function sendOwnerFailureDsn(params: {
  env: Env;
  deps?: RuntimeDeps;
  reason: string;
  targetTo: string;
  originalSubject: string;
  originalMessageId?: string | null;
  payloadBytes?: number;
  remediationHint?: string;
  incomingHeaders?: Headers;
  relayDomain?: string;
  ownerDestination?: string;
}): Promise<boolean> {
  const { env, deps } = params;
  if ((env.SEND_OWNER_DSN_ON_FAILURE ?? "true") === "false") return false;
  const dest = params.ownerDestination || env.DEFAULT_DESTINATION;
  const relayDomain = params.relayDomain || env.RELAY_DOMAIN;
  if (!dest || !env.RESEND_API_KEY) return false;

  // Loop guards: never send a DSN in response to another auto-submitted message, relay loop, or DSN
  if (params.incomingHeaders) {
    const autoSub = (params.incomingHeaders.get("auto-submitted") || "").toLowerCase();
    if (autoSub && autoSub !== "no") return false;
    if (params.incomingHeaders.get(DSN_LOOP_HEADER)) return false;
    if (params.incomingHeaders.get(RELAY_LOOP_HEADER)) return false;
  }

  // Deduplicate for 24h so retries don't spam the owner inbox
  const dedupKey = `dsn:${(await sha256Hex(`${params.originalMessageId || ""}:${params.reason}:${params.targetTo}`)).slice(0, 20)}`;
  if (env.PGP_ROUTING_KV) {
    try {
      const seen = await env.PGP_ROUTING_KV.get(dedupKey);
      if (seen) return false;
    } catch {
      // Proceed on KV error
    }
  }

  const bodyLines = [
    "Outbound encrypted email delivery failed (metadata-only report; message body omitted).",
    "",
    `Reason: ${params.reason}`,
    `Recipient: ${params.targetTo}`,
    `Subject: ${params.originalSubject}`,
    ...(params.originalMessageId ? [`Message-ID: ${params.originalMessageId}`] : []),
    ...(params.payloadBytes ? [`Payload Size: ${params.payloadBytes} bytes`] : []),
    ...(params.remediationHint ? ["", `Next step: ${params.remediationHint}`] : []),
  ].join("\r\n");

  const dsnFrom = `mailer-daemon@${relayDomain}`;
  const rawDsn = wrapEntityWithRfc5322Headers({
    fromHeader: `PGP Gateway <${dsnFrom}>`,
    toHeader: dest,
    subjectHeader: `[PGP-GW FAIL] ${sanitizeHeaderValue(params.reason).slice(0, 60)} — ${sanitizeHeaderValue(params.originalSubject).slice(0, 60)}`,
    dateHeader: new Date().toUTCString(),
    messageIdHeader: generateMessageId(relayDomain),
    inReplyTo: params.originalMessageId || undefined,
    extraHeaders: {
      [RELAY_LOOP_HEADER]: "1",
      [DSN_LOOP_HEADER]: "true",
      "Auto-Submitted": "auto-generated",
    },
    mimeEntityBytes: new TextEncoder().encode(
      `Content-Type: text/plain; charset="utf-8"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${bodyLines}\r\n`,
    ),
  });

  try {
    await dispatchViaResend(
      {
        mailFrom: dsnFrom,
        rcptTo: dest,
        rawMimeBytes: rawDsn,
        idempotencyKey: dedupKey,
      },
      env,
      deps,
    );
    if (env.PGP_ROUTING_KV) {
      await env.PGP_ROUTING_KV.put(dedupKey, "1", { expirationTtl: 86400 }).catch(() => {});
    }
    return true;
  } catch (err) {
    console.error("Failed to dispatch owner DSN:", err instanceof Error ? err.message : String(err));
    return false;
  }
}

/**
 * Resolves multi-domain relay configuration from `RELAY_DOMAINS_JSON`,
 * falling back cleanly to single-domain `RELAY_DOMAIN` / `RELAY_FROM` / `DEFAULT_DESTINATION`.
 */
export function getRelayDomainConfig(
  domain: string,
  env: Env,
): (RelayDomainConfig & { domain: string }) | null {
  const target = domain.trim().toLowerCase();
  if (!target) return null;

  if (env.RELAY_DOMAINS_JSON) {
    try {
      const map = JSON.parse(env.RELAY_DOMAINS_JSON) as Record<
        string,
        RelayDomainConfig
      >;
      for (const [k, v] of Object.entries(map)) {
        if (k.trim().toLowerCase() === target && v?.relayFrom && v?.defaultDestination) {
          return { ...v, domain: target };
        }
      }
    } catch {
      // Ignore malformed RELAY_DOMAINS_JSON and fall back to primary domain
    }
  }

  if (target === env.RELAY_DOMAIN.toLowerCase()) {
    return {
      domain: target,
      relayFrom: env.RELAY_FROM,
      inboundTargetDomain: env.INBOUND_TARGET_DOMAIN,
      defaultDestination: env.DEFAULT_DESTINATION,
    };
  }
  return null;
}

/**
 * Resolves per-correspondent policy overrides from KV:
 *   1. Exact address: `policy:<normalized_email>`
 *   2. Domain wildcard: `policy:@<domain>`
 */
export async function resolveCorrespondentPolicy(
  email: string,
  kv?: KVNamespace,
): Promise<CorrespondentPolicy | null> {
  if (!kv) return null;
  const parsed = parseEmailAddress(email);
  if (!parsed) return null;
  try {
    const exact = await kv.get<CorrespondentPolicy>(
      `policy:${parsed.normalized}`,
      "json",
    );
    const domainPol = await kv.get<CorrespondentPolicy>(
      `policy:@${parsed.domain}`,
      "json",
    );
    if (!exact && !domainPol) return null;
    return { ...(domainPol ?? {}), ...(exact ?? {}) };
  } catch {
    return null;
  }
}

/**
 * Resolves an authenticated outbound sender's household/multi-user identity via KV `sender:<email>` -> `route:<relay>`.
 */
async function resolveOutboundSenderRoute(
  senderEmail: string,
  kv?: KVNamespace,
): Promise<{ routeKey: string; route: RecipientRouteConfig } | null> {
  if (!kv) return null;
  const norm = parseEmailAddress(senderEmail)?.normalized ?? senderEmail.toLowerCase();
  try {
    const routeKey = await kv.get(`sender:${norm}`);
    if (!routeKey) return null;
    const cleanKey = routeKey.startsWith("route:") ? routeKey : `route:${routeKey}`;
    const route = await kv.get<RecipientRouteConfig>(cleanKey, "json");
    if (!route) return null;
    return { routeKey: cleanKey, route };
  } catch {
    return null;
  }
}

function resolveSenderIdentityFromRoute(
  route: RecipientRouteConfig | undefined,
  env: Env,
): NonNullable<OutboundSendRequest["senderIdentity"]> | undefined {
  if (!route) return undefined;
  const pgpPrivateKeyArmored =
    getEnvStringSecret(env, route.privateKeySecret) || route.privateKeyArmored;
  const smimePrivateKeyPem =
    getEnvStringSecret(env, route.smimePrivateKeySecret) || route.smimePrivateKeyPem;
  if (
    !pgpPrivateKeyArmored &&
    !route.publicKeyArmored &&
    !route.smimeCertPem &&
    !smimePrivateKeyPem
  ) {
    return undefined;
  }
  return {
    pgpPublicKeyArmored: route.publicKeyArmored,
    pgpPrivateKeyArmored,
    pgpPrivateKeyPassphrase:
      getEnvStringSecret(env, route.passphraseSecret) ??
      route.privateKeyPassphrase,
    smimeCertPem: route.smimeCertPem,
    smimePrivateKeyPem,
  };
}

/**
 * Verifies Resend / Svix webhook HMAC-SHA256 signature headers using Web Crypto.
 * Expects `svix-id`, `svix-timestamp`, and `svix-signature` headers + `RESEND_WEBHOOK_SECRET` (`whsec_...`).
 */
export async function verifySvixSignature(
  rawBody: string,
  headers: Headers,
  secret: string,
  nowMs = Date.now(),
): Promise<{ valid: boolean; svixId?: string; reason?: string }> {
  const svixId = headers.get("svix-id")?.trim();
  const svixTs = headers.get("svix-timestamp")?.trim();
  const svixSig = headers.get("svix-signature")?.trim();
  if (!svixId || !svixTs || !svixSig) {
    return { valid: false, reason: "Missing Svix signature headers" };
  }
  if (!/^[A-Za-z0-9_.-]{1,128}$/.test(svixId)) {
    return { valid: false, reason: "Malformed svix-id header" };
  }
  if (!/^\d{9,12}$/.test(svixTs)) {
    return { valid: false, svixId, reason: "Malformed svix-timestamp header" };
  }
  const tsSec = Number.parseInt(svixTs, 10);
  if (!Number.isFinite(tsSec) || Math.abs(nowMs / 1000 - tsSec) > 300) {
    return { valid: false, svixId, reason: "Webhook timestamp outside 5-minute tolerance" };
  }

  const keyB64 = secret.startsWith("whsec_") ? secret.slice(6) : secret;
  let keyBytes: Uint8Array;
  try {
    keyBytes = base64ToBytes(keyB64);
  } catch {
    return { valid: false, svixId, reason: "Invalid webhook secret encoding" };
  }

  const signedContent = `${svixId}.${svixTs}.${rawBody}`;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer.slice(keyBytes.byteOffset, keyBytes.byteOffset + keyBytes.byteLength) as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(signedContent)),
  );
  const expectedB64 = bytesToBase64(sigBuf);

  const candidates = svixSig.split(/\s+/).filter(Boolean);
  for (const cand of candidates) {
    const [ver, val] = cand.split(",", 2);
    if (ver === "v1" && val && (await timingSafeEqualString(val, expectedB64))) {
      return { valid: true, svixId };
    }
  }
  return { valid: false, svixId, reason: "Signature mismatch" };
}

/**
 * Weekly Cron expiry monitor: checks OpenPGP key & S/MIME certificate remaining validity days
 * and sends a deduplicated plaintext alert via Resend at <=30d (warning), <=7d (critical), or expired.
 */
export async function runScheduledExpiryCheck(
  env: Env,
  deps?: RuntimeDeps,
): Promise<{ alertsSent: string[] }> {
  const alertsSent: string[] = [];
  const checkAndAlert = async (
    kind: "pgp" | "smime",
    idLabel: string,
    daysRemaining: number | null,
    expiresIso: string | null,
  ) => {
    if (daysRemaining === null || daysRemaining > 30) return;
    const tier =
      daysRemaining <= 0 ? "expired" : daysRemaining <= 7 ? "crit_7d" : "warn_30d";
    const idHash = (await sha256Hex(idLabel)).slice(0, 16);
    const dedupKey = `__ops:alert:${kind}:${idHash}:${tier}`;
    if (env.PGP_ROUTING_KV) {
      const already = await env.PGP_ROUTING_KV.get(dedupKey).catch(() => null);
      if (already) return;
    }

    const sent = await sendOwnerFailureDsn({
      env,
      deps,
      reason: `${kind.toUpperCase()} credential ${tier} (${daysRemaining}d left, expires ${expiresIso ?? "unknown"})`,
      targetTo: env.DEFAULT_DESTINATION,
      originalSubject: `[Expiry Alert] ${kind.toUpperCase()} key/cert on ${env.RELAY_DOMAIN}`,
      remediationHint:
        kind === "pgp"
          ? "Extend/rotate your OpenPGP key, set PGP_PRIVATE_KEY_PREV to the old key during rollover, and update PGP_PUBLIC_KEY + PGP_PRIVATE_KEY."
          : "Renew your S/MIME certificate, set SMIME_PRIVATE_KEY_PEM_PREV during rollover, and update SMIME_CERT_PEM + SMIME_PRIVATE_KEY_PEM + DANE SMIMEA.",
    });

    if (sent) {
      if (env.PGP_ROUTING_KV) {
        await env.PGP_ROUTING_KV
          .put(dedupKey, new Date().toISOString(), { expirationTtl: 86400 * 14 })
          .catch(() => {});
      }
      alertsSent.push(`${kind}:${tier}`);
    }
  };

  if (env.PGP_PUBLIC_KEY) {
    try {
      const info = await getCachedPublicKeyInfo(env.PGP_PUBLIC_KEY);
      const days = info.expirationDate
        ? Math.floor((info.expirationDate.getTime() - Date.now()) / 86400000)
        : null;
      await checkAndAlert(
        "pgp",
        info.fingerprint,
        days,
        info.expirationDate?.toISOString().slice(0, 10) ?? null,
      );
    } catch {
      // Ignore parse errors during cron
    }
  }

  if (env.SMIME_CERT_PEM) {
    try {
      const leaf = getCachedSmimeIdentity(env.SMIME_CERT_PEM).certs[0];
      if (leaf) {
        const thumb = await getCertificateThumbprintSha256(leaf);
        const notAfter = leaf.notAfter?.value ?? null;
        const days = notAfter
          ? Math.floor((notAfter.getTime() - Date.now()) / 86400000)
          : null;
        await checkAndAlert(
          "smime",
          thumb,
          days,
          notAfter?.toISOString().slice(0, 10) ?? null,
        );
      }
    } catch {
      // Ignore parse errors during cron
    }
  }

  // Also inspect per-user household routes in KV (`route:*`)
  if (env.PGP_ROUTING_KV) {
    try {
      let cursor: string | undefined;
      for (let page = 0; page < 10; page++) {
        const listed = await env.PGP_ROUTING_KV.list({
          prefix: "route:",
          limit: 100,
          cursor,
        });
        for (const k of listed.keys) {
          const route = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(k.name, "json").catch(() => null);
          if (!route) continue;
          if (route.publicKeyArmored) {
            try {
              const rInfo = await getCachedPublicKeyInfo(route.publicKeyArmored);
              const rDays = rInfo.expirationDate
                ? Math.floor((rInfo.expirationDate.getTime() - Date.now()) / 86400000)
                : null;
              await checkAndAlert(
                "pgp",
                `${k.name.slice(6)}:${rInfo.fingerprint}`,
                rDays,
                rInfo.expirationDate?.toISOString().slice(0, 10) ?? null,
              );
            } catch {
              // Ignore per-route parse errors
            }
          }
          if (route.smimeCertPem) {
            try {
              const rLeaf = parsePemCertificates(route.smimeCertPem)[0];
              if (rLeaf) {
                const rThumb = await getCertificateThumbprintSha256(rLeaf);
                const rNotAfter = rLeaf.notAfter?.value ?? null;
                const rDays = rNotAfter
                  ? Math.floor((rNotAfter.getTime() - Date.now()) / 86400000)
                  : null;
                await checkAndAlert(
                  "smime",
                  `${k.name.slice(6)}:${rThumb}`,
                  rDays,
                  rNotAfter?.toISOString().slice(0, 10) ?? null,
                );
              }
            } catch {
              // Ignore per-route parse errors
            }
          }
        }
        if (listed.list_complete) break;
        cursor = listed.cursor;
      }
    } catch {
      // Ignore KV list errors during cron
    }
  }

  return { alertsSent };
}


export interface RuntimeDeps {
  fetchImpl?: typeof fetch;
  sendRawImpl?: (
    params: SmtpSendParams,
    env: Env,
  ) => Promise<{ smtpReply: string }>;
}

async function dispatchViaResend(
  params: SmtpSendParams,
  env: Env,
  deps?: RuntimeDeps,
): Promise<{ smtpReply: string }> {
  if (deps?.sendRawImpl) {
    return deps.sendRawImpl(params, env);
  }
  return sendRawEmailViaResendSmtp(params, {
    apiKey: env.RESEND_API_KEY,
    host: env.RESEND_SMTP_HOST || "smtp.resend.com",
    port: Number(env.RESEND_SMTP_PORT) || 465,
    ehloDomain: env.RELAY_DOMAIN,
  });
}

async function timingSafeEqualString(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [aHash, bHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const aBytes = new Uint8Array(aHash);
  const bBytes = new Uint8Array(bHash);
  let diff = 0;
  for (let i = 0; i < aBytes.byteLength; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0 && a.length === b.length;
}

/**
 * Checks Cloudflare's authoritative Authentication-Results header to ensure the sender
 * passed DMARC (or both SPF and DKIM) before allowing email-triggered outbound relay.
 * Anchors strictly on Cloudflare's authserv-id so upstream spoofed headers cannot bypass auth.
 */
export function hasPassingOutboundAuth(headers: Headers): boolean {
  const raw = headers.get("authentication-results") || "";
  if (!raw.trim()) return false;
  // Strip RFC 5322 quoted strings and (possibly nested) parenthesized comments before splitting entries
  let stripped = raw.replace(/"(?:\\.|[^"\\])*"/g, '""');
  for (let i = 0; i < 4 && stripped.includes("("); i++) {
    const next = stripped.replace(/\([^()]*\)/g, " ");
    if (next === stripped) break;
    stripped = next;
  }
  const entries = stripped
    .split(/,(?=\s*[a-z0-9.-]+\s*;)/i)
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);

  const cfEntries = entries.filter((e) =>
    /^(?:[a-z0-9-]+\.)*cloudflare\.(?:net|com)\s*;/.test(e),
  );
  // Fail closed if no Cloudflare-authored Authentication-Results entry is present
  if (cfEntries.length === 0) return false;
  // Fail closed if any Cloudflare-authored entry reports DMARC failure
  if (cfEntries.some((e) => /\bdmarc=fail\b/.test(e))) return false;
  const authoritative = cfEntries[0];
  if (/\bdmarc=pass\b/.test(authoritative)) return true;
  if (/\bspf=pass\b/.test(authoritative) && /\bdkim=pass\b/.test(authoritative)) {
    return true;
  }
  return false;
}

/**
 * Parses an email-triggered outbound target address from either:
 *   1. Subaddress syntax: `out+<local>=<domain>@<RELAY_DOMAIN>` (matches `out@<RELAY_DOMAIN>` rule with Subaddressing enabled)
 *   2. Explicit header:   `outbound@<RELAY_DOMAIN>` or `out@<RELAY_DOMAIN>` + `X-PGP-Target-To: <recipient>`
 */
export async function parseOutboundEmailTrigger(
  message: ForwardableEmailMessage,
  env: Env,
  rawInnerEntityBytes?: Uint8Array,
): Promise<{
  targetTo: string;
  targetToList: string[];
  targetCcList: string[];
  protocolOverride?: "pgp" | "smime" | "auto";
  authorized: boolean;
  reason?: string;
  storedReply?: ReplyTokenRecord | null;
  cleanedEntityBytes?: Uint8Array;
  relayDomain?: string;
  senderRoute?: RecipientRouteConfig;
} | null> {
  const parsedTo = parseEmailAddress(message.to);
  const domainCfg = parsedTo ? getRelayDomainConfig(parsedTo.domain, env) : null;
  if (!parsedTo || !domainCfg) {
    return null;
  }

  let targetTo: string | null = null;
  let targetToList: string[] = [];
  let targetCcList: string[] = [];
  let protocolOverride: "pgp" | "smime" | "auto" | undefined;
  let storedReply: ReplyTokenRecord | null = null;
  let cleanedEntityBytes: Uint8Array | undefined;

  // Format 1: Short KV reply token `r+<token>@pgp.example.com`
  if (parsedTo.localPart.startsWith("r+")) {
    const token = parsedTo.localPart.slice(2).trim().toLowerCase();
    if (token) {
      storedReply = await loadReplyTokenRecord(env.PGP_ROUTING_KV, token);
      if (storedReply?.targetTo && parseEmailAddress(storedReply.targetTo)) {
        targetTo = storedReply.targetTo;
      } else {
        return {
          targetTo: "",
          targetToList: [],
          targetCcList: [],
          authorized: false,
          reason: `Unknown or expired short reply token r+${token}@${domainCfg.domain}`,
        };
      }
    }
  }

  // Format 2: Stateless encoded `out+alice=example.com@pgp.example.com`
  if (!targetTo && parsedTo.localPart.startsWith("out+")) {
    const encodedTarget = parsedTo.localPart.slice(4);
    const eqIdx = encodedTarget.lastIndexOf("=");
    if (eqIdx > 0 && eqIdx < encodedTarget.length - 1) {
      const local = encodedTarget.slice(0, eqIdx).replace(/_eq_/g, "=");
      const domain = encodedTarget.slice(eqIdx + 1);
      const candidate = `${local}@${domain}`;
      if (parseEmailAddress(candidate)) {
        targetTo = candidate;
      }
    }
  }

  // Format 3: `send@`, `out@`, or `outbound@` with `X-PGP-Target-To` header OR first-line `To:` directive
  if (
    !targetTo &&
    (parsedTo.localPart === "send" ||
      parsedTo.localPart === "outbound" ||
      parsedTo.localPart === "out")
  ) {
    const headerTarget = message.headers.get("x-pgp-target-to")?.trim();
    if (headerTarget && parseEmailAddress(headerTarget)) {
      targetTo = parseEmailAddress(headerTarget)!.normalized;
      targetToList = [targetTo];
    } else if (rawInnerEntityBytes) {
      const directive = extractAndStripComposeDirectives(rawInnerEntityBytes);
      if (directive && directive.to.length > 0) {
        targetTo = directive.to[0];
        targetToList = directive.to;
        targetCcList = directive.cc;
        protocolOverride = directive.protocol;
        cleanedEntityBytes = directive.cleanedEntityBytes;
      }
    }
  }

  if (!targetTo) {
    return null;
  }
  if (targetToList.length === 0) {
    targetToList = [targetTo];
  }

  const allowed = new Set<string>(
    [
      ...(env.ALLOWED_OUTBOUND_SENDERS || "").split(","),
      ...(domainCfg.allowedSenders ?? []),
    ]
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );

  const senderNormalized =
    parseEmailAddress(message.from)?.normalized ?? message.from.toLowerCase();

  const senderMapping = await resolveOutboundSenderRoute(
    senderNormalized,
    env.PGP_ROUTING_KV,
  );
  const senderRoute = senderMapping?.route;
  if (senderRoute?.allowedSenders) {
    for (const s of senderRoute.allowedSenders) allowed.add(s.trim().toLowerCase());
  }

  if (!allowed.has(senderNormalized) && !senderRoute) {
    return {
      targetTo,
      targetToList,
      targetCcList,
      protocolOverride,
      authorized: false,
      reason: `Sender ${senderNormalized} is not in ALLOWED_OUTBOUND_SENDERS`,
      relayDomain: domainCfg.domain,
    };
  }

  // Enforce household owner isolation on short reply tokens (`r+<token>@`)
  if (storedReply?.ownerRoute) {
    const expectedOwner = storedReply.ownerRoute.toLowerCase();
    const senderRouteEmail = senderMapping?.routeKey?.replace(/^route:/i, "").toLowerCase();
    const isOwner =
      senderRouteEmail === expectedOwner ||
      (senderRoute?.relayFrom && senderRoute.relayFrom.toLowerCase() === expectedOwner) ||
      (!senderRoute && domainCfg.relayFrom.toLowerCase() === expectedOwner);
    if (!isOwner) {
      return {
        targetTo,
        targetToList,
        targetCcList,
        protocolOverride,
        authorized: false,
        reason: `Reply token belongs to ${expectedOwner} and cannot be used by ${senderNormalized}`,
        relayDomain: domainCfg.domain,
      };
    }
  }

  const requireAuth = (env.REQUIRE_OUTBOUND_AUTH ?? "true") !== "false";
  if (requireAuth && !hasPassingOutboundAuth(message.headers)) {
    return {
      targetTo,
      targetToList,
      targetCcList,
      protocolOverride,
      authorized: false,
      reason:
        "Outbound relay requires passing DMARC (or SPF+DKIM) Authentication-Results",
    };
  }

  return {
    targetTo,
    targetToList,
    targetCcList,
    protocolOverride,
    authorized: true,
    storedReply,
    cleanedEntityBytes,
    relayDomain: domainCfg.domain,
    senderRoute,
  };
}

/**
 * Resolves inbound recipient configuration:
 *   1. Exact match in KV (`route:<to>`)
 *   2. Base address without `+subaddress` in KV (`route:<base>@<domain>`)
 *   3. Dynamic mapping to `<baseLocal>@<INBOUND_TARGET_DOMAIN>`
 *   4. Fallback to `DEFAULT_DESTINATION`
 */
async function resolveInboundRoute(
  recipientAddress: string,
  env: Env,
): Promise<RecipientRouteConfig | null> {
  const parsed = parseEmailAddress(recipientAddress);
  const normalized = parsed?.normalized ?? recipientAddress.toLowerCase();
  const defaultMode: InboundMode =
    env.INBOUND_MODE === "retain_encryption"
      ? "retain_encryption"
      : env.INBOUND_MODE === "reencrypt_smime"
        ? "reencrypt_smime"
        : "decrypt_to_plaintext";

  const defaults: Omit<RecipientRouteConfig, "destination"> = {
    inboundMode: defaultMode,
    publicKeyArmored: env.PGP_PUBLIC_KEY,
    privateKeyArmored: env.PGP_PRIVATE_KEY,
    privateKeyPassphrase: env.PGP_PRIVATE_KEY_PASSPHRASE,
    protectSubject: env.PROTECT_SUBJECT === "true",
    injectBanner: (env.INJECT_VERIFICATION_BANNER ?? "true") !== "false",
    rewriteReplyAddress: (env.REWRITE_REPLY_ADDRESS ?? "true") !== "false",
    verifySender: true,
  };

  const domainCfg = parsed ? getRelayDomainConfig(parsed.domain, env) : null;
  const plusIdx = parsed ? parsed.localPart.indexOf("+") : -1;
  const subTag = parsed && plusIdx !== -1 ? parsed.localPart.slice(plusIdx) : "";
  const spliceTag = (dest: string, preserve?: boolean): string => {
    if (!subTag || preserve === false) return dest;
    const destParsed = parseEmailAddress(dest);
    if (!destParsed || destParsed.localPart.includes("+")) return dest;
    return `${destParsed.localPart}${subTag}@${destParsed.domain}`;
  };

  if (env.PGP_ROUTING_KV) {
    const exact = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
      `route:${normalized}`,
      "json",
    );
    if (exact) {
      return { ...defaults, ...exact };
    }

    if (parsed && plusIdx !== -1) {
      const baseLocal = parsed.localPart.slice(0, plusIdx);
      const baseRoute = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
        `route:${baseLocal}@${parsed.domain}`,
        "json",
      );
      if (baseRoute) {
        return {
          ...defaults,
          ...baseRoute,
          destination: spliceTag(baseRoute.destination, baseRoute.preserveSubaddress),
        };
      }
    }
  }

  const targetDomain = domainCfg?.inboundTargetDomain ?? env.INBOUND_TARGET_DOMAIN;
  let destination = domainCfg?.defaultDestination ?? env.DEFAULT_DESTINATION;
  if (parsed && targetDomain && parsed.localPart !== "pgp-relay") {
    const baseLocal = plusIdx !== -1 ? parsed.localPart.slice(0, plusIdx) : parsed.localPart;
    destination = `${baseLocal}${subTag}@${targetDomain.toLowerCase()}`;
  }

  if (!destination) {
    return null;
  }

  return {
    ...defaults,
    destination,
  };
}

export class OutboundKeyNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OutboundKeyNotFoundError";
  }
}

/**
 * Core outbound pipeline (used by both email-triggered outbound AND POST /send):
 * Discovers recipient public key via WKD, signs with PGP_PRIVATE_KEY, encrypts
 * to recipient's key (or falls back to RFC 3156 multipart/signed when allowed),
 * and sends raw RFC 5322 MIME via Resend SMTPS.
 */
export async function processOutboundEmail(
  req: OutboundSendRequest,
  env: Env,
  deps?: RuntimeDeps,
): Promise<{
  protocol: "pgp" | "smime";
  mode: "encrypted_and_signed" | "encrypted_only" | "signed_only" | "plaintext";
  wkdStatus: string;
  wkdMethod?: string;
  messageId: string;
}> {
  const fromAddress = sanitizeHeaderValue(req.from || env.RELAY_FROM);
  const toList = (Array.isArray(req.to) ? req.to : [req.to])
    .map((a) => sanitizeHeaderValue(a))
    .filter(Boolean);
  const ccList = (req.cc ? (Array.isArray(req.cc) ? req.cc : [req.cc]) : [])
    .map((a) => sanitizeHeaderValue(a))
    .filter(Boolean);
  const allRecipients: string[] = [];
  const seenNormalizedRcpts = new Set<string>();
  for (const r of [...toList, ...ccList]) {
    const norm = parseEmailAddress(r)?.normalized ?? r.toLowerCase();
    if (!seenNormalizedRcpts.has(norm)) {
      seenNormalizedRcpts.add(norm);
      allRecipients.push(r);
    }
  }
  const msgIdDomain = parseEmailAddress(fromAddress)?.domain || env.RELAY_DOMAIN;
  const sharedMessageId = req.messageId || generateMessageId(msgIdDomain);
  const toHeaderValue = toList.join(", ");
  const ccHeaderValue = ccList.length > 0 ? ccList.join(", ") : undefined;

  // For multi-recipient group threads (multiple To: or any Cc:), encrypt & deliver per recipient
  // so heterogeneous PGP + S/MIME recipients each receive valid ciphertext in the same group thread.
  if (allRecipients.length > 1) {
    // v9/Autocrypt-Gossip: pre-discover peer OpenPGP keys once and reuse across per-recipient sends
    const emitGossip = (env.EMIT_AUTOCRYPT_GOSSIP ?? "true") !== "false";
    const gossipHeadersByPeer = new Map<string, string>();
    const preDiscoveredPgp = new Map<string, import("./types.js").WkdLookupResult>();
    if (emitGossip && (req.encrypt ?? true)) {
      const peerLookups = await Promise.all(
        allRecipients.map(async (rcpt) => {
          const res = await discoverPublicKeyViaWkd(rcpt, {
            kv: env.PGP_ROUTING_KV,
            cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
            negativeCacheTtlSeconds: Number(env.NEGATIVE_CACHE_TTL_SECONDS) || 900,
            checkUsability: true,
            fetchImpl: deps?.fetchImpl,
            discoveryOrder: parseDiscoveryOrder(env.KEY_DISCOVERY_ORDER),
            daneRequireDnssec: (env.DANE_REQUIRE_DNSSEC ?? "true") !== "false",
          }).catch(() => null);
          return { rcpt, res };
        }),
      );
      for (const { rcpt, res } of peerLookups) {
        if (res) {
          const normRcpt = parseEmailAddress(rcpt)?.normalized ?? rcpt.toLowerCase();
          preDiscoveredPgp.set(normRcpt, res);
          if (res.status === "found" && res.publicKeyBytes) {
            const hdr = buildAutocryptGossipHeader(normRcpt, res.publicKeyBytes);
            if (hdr) gossipHeadersByPeer.set(normRcpt, hdr);
          }
        }
      }
    }

    let lastRes: {
      protocol: "pgp" | "smime";
      mode: "encrypted_and_signed" | "encrypted_only" | "signed_only" | "plaintext";
      wkdStatus: string;
      wkdMethod?: string;
      messageId: string;
    } | null = null;
    for (const singleRcpt of allRecipients) {
      const normSingle =
        parseEmailAddress(singleRcpt)?.normalized ?? singleRcpt.toLowerCase();
      const peerGossip = Array.from(gossipHeadersByPeer.entries())
        .filter(([addr]) => addr !== normSingle)
        .map(([, hdr]) => hdr);
      lastRes = await processSingleRecipientOutbound(
        {
          ...req,
          to: singleRcpt,
          cc: undefined,
          messageId: sharedMessageId,
        },
        toHeaderValue,
        ccHeaderValue,
        env,
        deps,
        peerGossip,
        preDiscoveredPgp.get(normSingle),
      );
    }
    return lastRes!;
  }

  return processSingleRecipientOutbound(
    {
      ...req,
      to: toList[0],
      cc: undefined,
      messageId: sharedMessageId,
    },
    toHeaderValue,
    ccHeaderValue,
    env,
    deps,
  );
}

async function processSingleRecipientOutbound(
  req: OutboundSendRequest & { to: string; messageId: string },
  toHeaderValue: string,
  ccHeaderValue: string | undefined,
  env: Env,
  deps?: RuntimeDeps,
  gossipHeaders: string[] = [],
  preDiscoveredPgpResult?: import("./types.js").WkdLookupResult,
): Promise<{
  protocol: "pgp" | "smime";
  mode: "encrypted_and_signed" | "encrypted_only" | "signed_only" | "plaintext";
  wkdStatus: string;
  wkdMethod?: string;
  messageId: string;
}> {
  const fromAddress = sanitizeHeaderValue(req.from || env.RELAY_FROM);
  const toAddress = sanitizeHeaderValue(req.to);
  const subject = sanitizeHeaderValue(req.subject || "(no subject)");

  // per-correspondent policy override (precedence: explicit req > policy:<email> > policy:@<domain> > env)
  const corrPolicy = await resolveCorrespondentPolicy(toAddress, env.PGP_ROUTING_KV);
  const protocolPref =
    req.protocol ?? corrPolicy?.outboundProtocol ?? env.OUTBOUND_PROTOCOL ?? "auto";
  const effectiveSmimeCertPem = req.senderIdentity?.smimeCertPem || env.SMIME_CERT_PEM;
  const effectiveSmimeKeyPem =
    req.senderIdentity?.smimePrivateKeyPem || env.SMIME_PRIVATE_KEY_PEM;
  const effectivePgpPubKey = req.senderIdentity?.pgpPublicKeyArmored || env.PGP_PUBLIC_KEY;
  const effectivePgpPrivKey =
    req.senderIdentity?.pgpPrivateKeyArmored || env.PGP_PRIVATE_KEY;
  const effectivePgpPass =
    req.senderIdentity?.pgpPrivateKeyPassphrase ?? env.PGP_PRIVATE_KEY_PASSPHRASE;

  const hasSmimeIdentity = Boolean(effectiveSmimeCertPem && effectiveSmimeKeyPem);
  const shouldSign = req.sign ?? Boolean(effectivePgpPrivKey || hasSmimeIdentity);
  const shouldEncrypt = req.encrypt ?? true;
  const requireEncryption =
    req.requireEncryption ??
    corrPolicy?.requireEncryption ??
    env.OUTBOUND_REQUIRE_ENCRYPTION === "true";
  const protectSubject =
    req.protectSubject ??
    corrPolicy?.protectSubject ??
    env.PROTECT_SUBJECT === "true";

  const negCacheTtl = Number(env.NEGATIVE_CACHE_TTL_SECONDS) || 900;
  const maxOutboundWireBytes =
    Number(env.MAX_OUTBOUND_WIRE_BYTES) || DEFAULT_MAX_OUTBOUND_WIRE_BYTES;

  // 0. Parallel S/MIME + OpenPGP discovery under "auto" mode to cut tail latency
  const trySmime =
    protocolPref === "smime" ||
    Boolean(req.recipientSmimeCertPem) ||
    (protocolPref === "auto" && hasSmimeIdentity);

  const shouldParallelPgp =
    protocolPref === "auto" &&
    trySmime &&
    shouldEncrypt &&
    !preDiscoveredPgpResult &&
    !req.recipientSmimeCertPem &&
    !req.recipientPublicKeyArmored;

  const parallelPgpPromise = shouldParallelPgp
    ? discoverPublicKeyViaWkd(toAddress, {
        kv: env.PGP_ROUTING_KV,
        cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
        negativeCacheTtlSeconds: negCacheTtl,
        checkUsability: true,
        fetchImpl: deps?.fetchImpl,
        discoveryOrder: parseDiscoveryOrder(env.KEY_DISCOVERY_ORDER),
        daneRequireDnssec: (env.DANE_REQUIRE_DNSSEC ?? "true") !== "false",
      })
    : undefined;

  if (trySmime) {
    let recipientSmimeCert = req.recipientSmimeCertPem
      ? parsePemCertificates(req.recipientSmimeCertPem)[0]
      : undefined;
    let smimeDiscoveryMethod: string | undefined = recipientSmimeCert
      ? "override"
      : undefined;

    if (!recipientSmimeCert && shouldEncrypt) {
      const smimeLookup = await discoverSmimeCertificate(toAddress, {
        kv: env.PGP_ROUTING_KV,
        fetchImpl: deps?.fetchImpl,
        daneRequireDnssec: (env.DANE_REQUIRE_DNSSEC ?? "true") !== "false",
        negativeCacheTtlSeconds: Math.max(negCacheTtl, 1800),
      });
      if (smimeLookup.status === "found" && smimeLookup.certificate) {
        recipientSmimeCert = smimeLookup.certificate;
        smimeDiscoveryMethod = smimeLookup.method;
      }
    }

    const useSmimeForMessage =
      Boolean(recipientSmimeCert) ||
      protocolPref === "smime" ||
      (protocolPref === "auto" &&
        !effectivePgpPrivKey &&
        hasSmimeIdentity);

    if (useSmimeForMessage) {
      if (!recipientSmimeCert && requireEncryption && protocolPref === "smime") {
        throw new OutboundKeyNotFoundError(
          `No S/MIME certificate found (KV or DANE SMIMEA) for ${toAddress} and encryption is required`,
        );
      }

      if (recipientSmimeCert || protocolPref === "smime") {
        const innerEntityBytes = req.rawMimeEntityBytes
          ? req.rawMimeEntityBytes
          : req.rawMimeEntityBase64
            ? base64ToBytes(req.rawMimeEntityBase64)
            : buildStructuredMimeEntityBytes({
                text: req.text,
                html: req.html,
                attachments: req.attachments,
              });

        const messageId = req.messageId;
        const dateHeader = new Date().toUTCString();
        const outboundReplyTo = req.replyTo || fromAddress;
        const cachedSmime = effectiveSmimeCertPem
          ? getCachedSmimeIdentity(effectiveSmimeCertPem, effectiveSmimeKeyPem)
          : { certs: [], pkcs8: undefined };
        const smimeCerts = cachedSmime.certs;
        const signerCert = smimeCerts[0];
        const chainCerts = smimeCerts.slice(1);
        const signerPkcs8 = cachedSmime.pkcs8;

        let payloadToSend = innerEntityBytes;
        let didSign = false;

        if (shouldSign && signerCert && signerPkcs8) {
          const signed = await signSmimeDetached({
            entityBytes: innerEntityBytes,
            signerCert,
            signerPrivateKeyPkcs8: signerPkcs8,
            chainCerts,
          });
          payloadToSend = buildSmimeMultipartSignedEntityBytes({
            canonicalEntityBytes: signed.canonicalEntityBytes,
            signatureDer: signed.signatureDer,
          }).entityBytes;
          didSign = true;
        }

        const baseExtraHeaders: Record<string, string> = {
          [RELAY_LOOP_HEADER]: "1",
          "X-PGP-Protocol": "smime",
          "X-PGP-WKD-Status": recipientSmimeCert ? "found" : "not_found",
        };
        if (smimeDiscoveryMethod) {
          baseExtraHeaders["X-PGP-WKD-Method"] = smimeDiscoveryMethod;
        }

        let finalRawBytes: Uint8Array;
        let mode:
          | "encrypted_and_signed"
          | "encrypted_only"
          | "signed_only"
          | "plaintext";

        if (recipientSmimeCert) {
          const envelopedDer = await encryptSmimeEnveloped({
            payloadBytes: payloadToSend,
            recipientCert: recipientSmimeCert,
            senderCert: signerCert,
            cipher: "AES-CBC",
            rsaPadding: corrPolicy?.smimeRsaPadding ?? env.SMIME_RSA_PADDING,
          });
          mode = didSign ? "encrypted_and_signed" : "encrypted_only";
          baseExtraHeaders["X-PGP-Relay-Action"] = `smime_${mode}`;
          finalRawBytes = buildSmimeEnvelopedEmailBytes({
            fromHeader: fromAddress,
            toHeader: toHeaderValue,
            ccHeader: ccHeaderValue,
            replyToHeader: outboundReplyTo,
            subjectHeader: subject,
            dateHeader,
            messageIdHeader: messageId,
            inReplyTo: req.inReplyTo,
            references: req.references,
            extraHeaders: baseExtraHeaders,
            envelopedDer,
          });
        } else if (didSign) {
          mode = "signed_only";
          baseExtraHeaders["X-PGP-Relay-Action"] = "smime_signed_only";
          finalRawBytes = wrapEntityWithRfc5322Headers({
            fromHeader: fromAddress,
            toHeader: toHeaderValue,
            ccHeader: ccHeaderValue,
            replyToHeader: outboundReplyTo,
            subjectHeader: subject,
            dateHeader,
            messageIdHeader: messageId,
            inReplyTo: req.inReplyTo,
            references: req.references,
            extraHeaders: baseExtraHeaders,
            mimeEntityBytes: payloadToSend,
          });
        } else {
          mode = "plaintext";
          baseExtraHeaders["X-PGP-Relay-Action"] = "plaintext";
          finalRawBytes = wrapEntityWithRfc5322Headers({
            fromHeader: fromAddress,
            toHeader: toHeaderValue,
            ccHeader: ccHeaderValue,
            replyToHeader: outboundReplyTo,
            subjectHeader: subject,
            dateHeader,
            messageIdHeader: messageId,
            inReplyTo: req.inReplyTo,
            references: req.references,
            extraHeaders: baseExtraHeaders,
            mimeEntityBytes: innerEntityBytes,
          });
        }

        if (finalRawBytes.byteLength > maxOutboundWireBytes) {
          throw new Error(
            `Outbound S/MIME payload (${finalRawBytes.byteLength} bytes) exceeds limit (${maxOutboundWireBytes} bytes)`,
          );
        }
        const smimeIdemKey = (
          await sha256Hex(`outbound:smime:${toAddress}:${messageId}`)
        ).slice(0, 32);
        await dispatchViaResend(
          {
            mailFrom: fromAddress,
            rcptTo: toAddress,
            rawMimeBytes: finalRawBytes,
            idempotencyKey: smimeIdemKey,
          },
          env,
          deps,
        );

        return {
          protocol: "smime",
          mode,
          wkdStatus: recipientSmimeCert ? "found" : "not_found",
          wkdMethod: smimeDiscoveryMethod,
          messageId,
        };
      }
    }
  }

  // 1. Discover recipient's OpenPGP public key via multi-source waterfall
  let recipientKey: openpgp.Key | undefined;
  let wkdStatus = "skipped";
  let wkdMethod: string | undefined;

  if (shouldEncrypt) {
    if (req.recipientPublicKeyArmored) {
      recipientKey = await openpgp.readKey({
        armoredKey: req.recipientPublicKeyArmored,
      });
      wkdStatus = "override";
    } else {
      const wkdResult =
        preDiscoveredPgpResult !== undefined
          ? preDiscoveredPgpResult
          : parallelPgpPromise !== undefined
            ? await parallelPgpPromise
            : await discoverPublicKeyViaWkd(toAddress, {
              kv: env.PGP_ROUTING_KV,
              cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
              negativeCacheTtlSeconds: negCacheTtl,
              checkUsability: true,
              fetchImpl: deps?.fetchImpl,
              discoveryOrder: parseDiscoveryOrder(env.KEY_DISCOVERY_ORDER),
              daneRequireDnssec: (env.DANE_REQUIRE_DNSSEC ?? "true") !== "false",
            });
      wkdStatus = wkdResult.status;
      wkdMethod = wkdResult.method;
      if (wkdResult.status === "found" && wkdResult.publicKeyBytes) {
        recipientKey = await openpgp.readKey({
          binaryKey: wkdResult.publicKeyBytes,
        });
      }
    }

    if (!recipientKey && requireEncryption) {
      throw new OutboundKeyNotFoundError(
        `No OpenPGP public key found via WKD for ${toAddress} and encryption is required`,
      );
    }
  }

  // 2. Load private signing key (supports per-user household identity)
  let signingKey: openpgp.PrivateKey | undefined;
  if (shouldSign) {
    if (!effectivePgpPrivKey) {
      throw new Error(
        "Signing requested but PGP_PRIVATE_KEY secret is not configured",
      );
    }
    signingKey = await loadPrivateKey(effectivePgpPrivKey, effectivePgpPass);
  }

  // 3. Build binary-safe inner MIME entity (with Protected Headers + Autocrypt-Gossip when encrypting)
  const innerProtectedList: string[] = [];
  if (recipientKey && protectSubject) {
    innerProtectedList.push(
      `Subject: ${subject}`,
      `From: ${fromAddress}`,
      `To: ${toAddress}`,
    );
  }
  if (recipientKey && gossipHeaders.length > 0) {
    innerProtectedList.push(...gossipHeaders);
  }
  const protectedHeaders =
    innerProtectedList.length > 0 ? innerProtectedList : undefined;

  const hasRawMimeInput = Boolean(req.rawMimeEntityBytes || req.rawMimeEntityBase64);
  let innerEntityBytes = req.rawMimeEntityBytes
    ? req.rawMimeEntityBytes
    : req.rawMimeEntityBase64
      ? base64ToBytes(req.rawMimeEntityBase64)
      : buildStructuredMimeEntityBytes({
          text: req.text,
          html: req.html,
          attachments: req.attachments,
          protectedHeaders,
        });

  // Inject Protected Headers (Subject/From/To + protected-headers="v1") and Autocrypt-Gossip on raw MIME input
  if (hasRawMimeInput && recipientKey && innerProtectedList.length > 0) {
    innerEntityBytes = injectProtectedHeadersIntoMimeEntity(
      innerEntityBytes,
      innerProtectedList,
      Boolean(protectSubject),
    );
  }

  const messageId = req.messageId;
  const dateHeader = new Date().toUTCString();
  const baseExtraHeaders: Record<string, string> = {
    [RELAY_LOOP_HEADER]: "1",
    "X-PGP-WKD-Status": wkdStatus,
  };
  if (wkdMethod) {
    baseExtraHeaders["X-PGP-WKD-Method"] = wkdMethod;
  }
  if (
    (env.EMIT_AUTOCRYPT_HEADER ?? "true") !== "false" &&
    effectivePgpPubKey
  ) {
    const autocryptVal = await buildOutboundAutocryptHeader(
      fromAddress,
      effectivePgpPubKey,
      "mutual",
    );
    if (autocryptVal) {
      baseExtraHeaders["Autocrypt"] = autocryptVal;
    }
  }

  // Ensure external recipient's Reply goes back to your PGP gateway address
  const outboundReplyTo = req.replyTo || fromAddress;

  let finalRawBytes: Uint8Array;
  let mode:
    | "encrypted_and_signed"
    | "encrypted_only"
    | "signed_only"
    | "plaintext";

  if (recipientKey) {
    const armoredCiphertext = await encryptBinaryPayload({
      payloadBytes: innerEntityBytes,
      recipientPublicKey: recipientKey,
      signingKey,
    });
    mode = signingKey ? "encrypted_and_signed" : "encrypted_only";
    baseExtraHeaders["X-PGP-Relay-Action"] = mode;

    finalRawBytes = buildMultipartEncryptedEmailBytes({
      fromHeader: fromAddress,
      toHeader: toHeaderValue,
      ccHeader: ccHeaderValue,
      replyToHeader: outboundReplyTo,
      subjectHeader: protectSubject ? "..." : subject,
      dateHeader,
      messageIdHeader: messageId,
      inReplyTo: req.inReplyTo,
      references: req.references,
      extraHeaders: baseExtraHeaders,
      armoredCiphertext,
    });
  } else if (
    shouldSign &&
    env.OUTBOUND_SIGNED_FALLBACK_PROTOCOL === "smime" &&
    hasSmimeIdentity &&
    effectiveSmimeCertPem &&
    effectiveSmimeKeyPem
  ) {
    const cachedSmime = getCachedSmimeIdentity(effectiveSmimeCertPem, effectiveSmimeKeyPem);
    const smimeCerts = cachedSmime.certs;
    const signerPkcs8 = cachedSmime.pkcs8!;
    const signed = await signSmimeDetached({
      entityBytes: innerEntityBytes,
      signerCert: smimeCerts[0],
      signerPrivateKeyPkcs8: signerPkcs8,
      chainCerts: smimeCerts.slice(1),
    });
    const signedMultipart = buildSmimeMultipartSignedEntityBytes({
      canonicalEntityBytes: signed.canonicalEntityBytes,
      signatureDer: signed.signatureDer,
    });
    mode = "signed_only";
    baseExtraHeaders["X-PGP-Protocol"] = "smime";
    baseExtraHeaders["X-PGP-Relay-Action"] = "smime_signed_only";

    finalRawBytes = wrapEntityWithRfc5322Headers({
      fromHeader: fromAddress,
      toHeader: toHeaderValue,
      ccHeader: ccHeaderValue,
      replyToHeader: outboundReplyTo,
      subjectHeader: subject,
      dateHeader,
      messageIdHeader: messageId,
      inReplyTo: req.inReplyTo,
      references: req.references,
      extraHeaders: baseExtraHeaders,
      mimeEntityBytes: signedMultipart.entityBytes,
    });

    if (finalRawBytes.byteLength > maxOutboundWireBytes) {
      throw new Error(
        `Outbound S/MIME signed payload (${finalRawBytes.byteLength} bytes) exceeds limit (${maxOutboundWireBytes} bytes)`,
      );
    }
    const smimeFallbackIdemKey = (
      await sha256Hex(`outbound:smime-fallback:${toAddress}:${messageId}`)
    ).slice(0, 32);
    await dispatchViaResend(
      {
        mailFrom: fromAddress,
        rcptTo: toAddress,
        rawMimeBytes: finalRawBytes,
        idempotencyKey: smimeFallbackIdemKey,
      },
      env,
      deps,
    );
    return { protocol: "smime", mode, wkdStatus, wkdMethod, messageId };
  } else if (signingKey) {
    const armoredSignature = await signBinaryPayloadDetached({
      payloadBytes: innerEntityBytes,
      signingKey,
    });
    const signedEntity = buildMultipartSignedEntityBytes({
      signedEntityBytes: innerEntityBytes,
      armoredSignature,
    });
    mode = "signed_only";
    baseExtraHeaders["X-PGP-Relay-Action"] = mode;

    finalRawBytes = wrapEntityWithRfc5322Headers({
      fromHeader: fromAddress,
      toHeader: toHeaderValue,
      ccHeader: ccHeaderValue,
      replyToHeader: outboundReplyTo,
      subjectHeader: subject,
      dateHeader,
      messageIdHeader: messageId,
      inReplyTo: req.inReplyTo,
      references: req.references,
      extraHeaders: baseExtraHeaders,
      mimeEntityBytes: signedEntity.entityBytes,
    });
  } else {
    mode = "plaintext";
    baseExtraHeaders["X-PGP-Relay-Action"] = mode;

    finalRawBytes = wrapEntityWithRfc5322Headers({
      fromHeader: fromAddress,
      toHeader: toHeaderValue,
      ccHeader: ccHeaderValue,
      replyToHeader: outboundReplyTo,
      subjectHeader: subject,
      dateHeader,
      messageIdHeader: messageId,
      inReplyTo: req.inReplyTo,
      references: req.references,
      extraHeaders: baseExtraHeaders,
      mimeEntityBytes: innerEntityBytes,
    });
  }

  if (finalRawBytes.byteLength > maxOutboundWireBytes) {
    throw new Error(
      `Outbound OpenPGP payload (${finalRawBytes.byteLength} bytes) exceeds limit (${maxOutboundWireBytes} bytes)`,
    );
  }
  const pgpIdemKey = (
    await sha256Hex(`outbound:pgp:${toAddress}:${messageId}`)
  ).slice(0, 32);
  await dispatchViaResend(
    {
      mailFrom: fromAddress,
      rcptTo: toAddress,
      rawMimeBytes: finalRawBytes,
      idempotencyKey: pgpIdemKey,
    },
    env,
    deps,
  );

  return { protocol: "pgp", mode, wkdStatus, wkdMethod, messageId };
}

/**
 * Core email handler separated for testability with injectable RuntimeDeps.
 */
export async function handleEmailEvent(
  message: ForwardableEmailMessage,
  env: Env,
  _ctx: ExecutionContext,
  deps?: RuntimeDeps,
): Promise<void> {
  // 1. Loop guard
  if (message.headers.get(RELAY_LOOP_HEADER)) {
    message.setReject("Mail loop detected by PGP relay");
    return;
  }

  // 2. Size guard (~18 MiB raw -> safely under 25 MiB after ~33% PGP armor overhead)
  const maxRawBytes = Number(env.MAX_RAW_BYTES) || DEFAULT_MAX_RAW_BYTES;
  if (message.rawSize > maxRawBytes) {
    message.setReject(
      `Message exceeds PGP relay size limit (${maxRawBytes} bytes)`,
    );
    return;
  }

  // 3. Read single-use raw stream once into binary-safe Uint8Array
  const rawBytes = await streamToBytes(message.raw);
  const { headerBytes, bodyBytes } = splitRawEmailBytes(rawBytes);

  // 4. DIRECTION A: Outbound (Plaintext email -> Worker -> Sign + Key-Discovery Encrypt -> Resend -> Arbitrary Recipient)
  const baseInnerEntity = buildInnerMimeEntityBytes(headerBytes, bodyBytes);
  const outboundTrigger = await parseOutboundEmailTrigger(
    message,
    env,
    baseInnerEntity,
  );
  if (outboundTrigger) {
    if (!outboundTrigger.authorized) {
      message.setReject(
        outboundTrigger.reason || "Unauthorized outbound relay sender",
      );
      return;
    }

    // v8/replay deduplication (24h KV window keyed by Message-ID, or SHA-256 fallback if absent)
    const triggerMessageId = message.headers.get("message-id")?.trim();
    const replayKey = triggerMessageId
      ? `outbound-seen:${(await sha256Hex(triggerMessageId)).slice(0, 24)}`
      : `outbound-seen-body:${(
          await sha256Hex(
            `${message.from}|${message.to}|${message.headers.get("subject") || ""}|${message.headers.get("date") || ""}|${rawBytes.byteLength}`,
          )
        ).slice(0, 24)}`;
    if (replayKey && env.PGP_ROUTING_KV) {
      try {
        const alreadySent = await env.PGP_ROUTING_KV.get(replayKey);
        if (alreadySent) {
          message.setReject("Duplicate outbound relay trigger (already processed)");
          return;
        }
      } catch {
        // Ignore transient KV error
      }
    }

    const originalSubject = message.headers.get("subject") || "(no subject)";

    // Restore exact external In-Reply-To & preserve full References chain (including Apple Mail's Message-ID)
    // so both Apple Mail and the external recipient stay in ONE single thread.
    const activeOutboundDomain =
      outboundTrigger.relayDomain ||
      outboundTrigger.storedReply?.relayDomain ||
      env.RELAY_DOMAIN;
    const outboundDomainCfg = getRelayDomainConfig(activeOutboundDomain, env);
    const activeFrom =
      outboundTrigger.storedReply?.recipientAlias ||
      outboundTrigger.senderRoute?.relayFrom ||
      outboundDomainCfg?.relayFrom ||
      env.RELAY_FROM;
    const resolvedSenderIdentity = resolveSenderIdentityFromRoute(
      outboundTrigger.senderRoute,
      env,
    );

    // Strip echoed internal verification banners on BOTH r+<token>@ replies and send@ composes
    const scrubbedEntityBytes = stripEchoedVerificationBanner(
      outboundTrigger.cleanedEntityBytes ?? baseInnerEntity,
    );

    // Merge stored encrypted group CC peers when replying via r+<token>@ so Apple Mail Reply stays encrypted to the full group
    const mergedCcSet = new Set<string>(
      outboundTrigger.targetCcList.map((a) => a.toLowerCase()),
    );
    const toLowerSet = new Set(
      outboundTrigger.targetToList.map((a) => a.toLowerCase()),
    );
    if (outboundTrigger.storedReply?.groupCc) {
      for (const peer of outboundTrigger.storedReply.groupCc) {
        const lp = peer.toLowerCase();
        if (!toLowerSet.has(lp) && lp !== activeFrom.toLowerCase()) {
          mergedCcSet.add(lp);
        }
      }
    }
    const mergedCcList = Array.from(mergedCcSet);

    const allRelayDomains = getAllRelayDomains(env);
    const outboundThread = buildOutboundThreadHeaders({
      incomingMessageId: message.headers.get("message-id"),
      incomingInReplyTo: message.headers.get("in-reply-to"),
      incomingReferences: message.headers.get("references"),
      relayDomain: allRelayDomains.length > 0 ? allRelayDomains : activeOutboundDomain,
      storedReply: outboundTrigger.storedReply,
    });

    try {
      await processOutboundEmail(
        {
          from: activeFrom,
          to: outboundTrigger.targetToList,
          cc: mergedCcList.length > 0 ? mergedCcList : undefined,
          subject: originalSubject,
          protocol: outboundTrigger.protocolOverride ?? outboundTrigger.storedReply?.preferredProtocol,
          rawMimeEntityBytes: scrubbedEntityBytes,
          inReplyTo: outboundThread.inReplyTo,
          references: outboundThread.references,
          replyTo: activeFrom,
          senderIdentity: resolvedSenderIdentity,
        },
        env,
        deps,
      );
      // Mark replay key ONLY after successful 250 OK delivery
      if (replayKey && env.PGP_ROUTING_KV) {
        await env.PGP_ROUTING_KV.put(replayKey, "1", { expirationTtl: 86400 }).catch(() => {});
      }
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const isPermanentSmtp = err instanceof SmtpError && !err.retryable;
      const isKeyMissing = err instanceof OutboundKeyNotFoundError;
      if (isKeyMissing || isPermanentSmtp) {
        await recordMetadataDlq(env.PGP_ROUTING_KV, {
          direction: "outbound",
          protocol: outboundTrigger.protocolOverride ?? "auto",
          errorCode: isKeyMissing ? "key_not_found" : `smtp_${(err as SmtpError).code}`,
          messageId: triggerMessageId,
        });
        await sendOwnerFailureDsn({
          env,
          deps,
          reason: errMsg,
          targetTo: outboundTrigger.targetToList.join(", "),
          originalSubject,
          originalMessageId: triggerMessageId,
          payloadBytes: message.rawSize,
          remediationHint: isKeyMissing
            ? "Pin the recipient's key via /admin/kv or disable OUTBOUND_REQUIRE_ENCRYPTION."
            : "Verify recipient address and Resend domain status.",
          incomingHeaders: message.headers,
          relayDomain: activeOutboundDomain,
          ownerDestination:
            outboundTrigger.senderRoute?.destination ||
            outboundDomainCfg?.defaultDestination ||
            env.DEFAULT_DESTINATION,
        });
        message.setReject(errMsg);
        return;
      }
      // Rethrow transient 4xx / socket errors so Cloudflare Email Routing issues 4xx retry
      throw err;
    }
    return;
  }

  // 5. DIRECTION B: Inbound (External -> Worker -> Verify + Decrypt OR Retain Encryption -> Your Domain)
  const route = await resolveInboundRoute(message.to, env);
  if (!route) {
    message.setReject(`No PGP routing configuration for recipient ${message.to}`);
    return;
  }

  const contentType = message.headers.get("content-type") || "";
  const originalFromHeader = message.headers.get("from") || message.from;
  const senderForWkd =
    parseEmailAddress(originalFromHeader)?.normalized ?? message.from;
  const originalSubject = message.headers.get("subject") || "(no subject)";
  // Opportunistically cache sender's Autocrypt public key (if present) into KV
  await cacheAutocryptKeyFromHeaders(
    message.headers,
    senderForWkd,
    env.PGP_ROUTING_KV,
  );

  const wkdOptions = {
    kv: env.PGP_ROUTING_KV,
    cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
    fetchImpl: deps?.fetchImpl,
    discoveryOrder: parseDiscoveryOrder(env.KEY_DISCOVERY_ORDER),
    daneRequireDnssec: (env.DANE_REQUIRE_DNSSEC ?? "true") !== "false",
  };

  // Build RFC 5322 single-thread headers (seeding References with sender's original Message-ID
  // so Resend/SES Message-ID rewriting never splits threads in Apple Mail or the external client)
  const inboundThread = buildInboundThreadHeaders({
    originalMessageId: message.headers.get("message-id"),
    originalInReplyTo: message.headers.get("in-reply-to"),
    originalReferences: message.headers.get("references"),
  });

  // Compute automatic Reply-To / From rewriting:
  // Uses short KV token `r+<token>@<RELAY_DOMAIN>` when PGP_ROUTING_KV is bound (unless REPLY_ADDRESS_STYLE="encoded_out"),
  // otherwise falls back cleanly to stateless `out+<local>=<domain>@<RELAY_DOMAIN>`.
  // Apply per-correspondent inbound policy overrides (`policy:<sender>` / `policy:@<domain>`)
  const inboundPolicy = await resolveCorrespondentPolicy(
    senderForWkd,
    env.PGP_ROUTING_KV,
  );
  if (inboundPolicy?.injectBanner !== undefined) {
    route.injectBanner = inboundPolicy.injectBanner;
  }
  if (inboundPolicy?.verifySender !== undefined) {
    route.verifySender = inboundPolicy.verifySender;
  }
  if (inboundPolicy?.protectSubject !== undefined) {
    route.protectSubject = inboundPolicy.protectSubject;
  }

  const parsedInboundTo = parseEmailAddress(message.to);
  const activeInboundDomain = parsedInboundTo?.domain || env.RELAY_DOMAIN;
  const inboundDomainCfg = getRelayDomainConfig(activeInboundDomain, env);
  const activeRelayFrom =
    route.relayFrom || inboundDomainCfg?.relayFrom || env.RELAY_FROM;
  const recipientBaseEmail = parsedInboundTo
    ? `${parsedInboundTo.localPart.split("+")[0]}@${parsedInboundTo.domain}`
    : undefined;
  const recipientAlias =
    parsedInboundTo && parsedInboundTo.localPart.includes("+")
      ? parsedInboundTo.normalized
      : undefined;

  const replyStyle = env.REPLY_ADDRESS_STYLE || "auto";
  const useShortToken =
    Boolean(env.PGP_ROUTING_KV) &&
    (replyStyle === "auto" || replyStyle === "short_token");

  let autoReplyAddr: string;
  let computedShortToken: string | undefined;
  const inboundGroupCc: string[] = [];
  if (useShortToken) {
    computedShortToken = await computeShortReplyToken(
      senderForWkd,
      activeInboundDomain,
      recipientBaseEmail,
    );
    autoReplyAddr = encodeShortReplyAddress(computedShortToken, activeInboundDomain);
    // Extract external group CC peers so encrypted group replies via Apple Mail stay encrypted
    const rawCcHeader = message.headers.get("cc") || "";
    const rawToHeader = message.headers.get("to") || "";
    const selfAddresses = new Set(
      [
        parsedInboundTo?.normalized,
        recipientBaseEmail,
        activeRelayFrom.toLowerCase(),
        route.destination.toLowerCase(),
        senderForWkd.toLowerCase(),
      ].filter(Boolean) as string[],
    );
    for (const rawList of [rawCcHeader, rawToHeader]) {
      for (const token of rawList.split(",")) {
        const parsedPeer = parseEmailAddress(token);
        if (
          parsedPeer &&
          !selfAddresses.has(parsedPeer.normalized) &&
          !inboundGroupCc.includes(parsedPeer.normalized)
        ) {
          inboundGroupCc.push(parsedPeer.normalized);
        }
      }
    }

    await saveReplyTokenRecord(
      env.PGP_ROUTING_KV,
      computedShortToken,
      {
        targetTo: senderForWkd,
        senderDisplayName: originalFromHeader,
        ownerRoute: recipientBaseEmail,
        recipientAlias,
        relayDomain: activeInboundDomain,
        ...(inboundGroupCc.length > 0 ? { groupCc: inboundGroupCc } : {}),
        originalMessageId: inboundThread.originalMessageId,
        originalReferences: inboundThread.references,
        subject: originalSubject,
        updatedAt: new Date().toISOString(),
      },
      Number(env.REPLY_TOKEN_TTL_SECONDS) || 7776000,
    );
  } else {
    autoReplyAddr = encodeOutboundReplyAddress(senderForWkd, activeInboundDomain);
  }

  const rewrittenFromHeader = route.rewriteReplyAddress
    ? buildRewrittenSenderHeader(originalFromHeader, autoReplyAddr, "(PGP)")
    : buildRelayFromHeader(originalFromHeader, activeRelayFrom);
  const rewrittenReplyToHeader = route.rewriteReplyAddress
    ? buildRewrittenSenderHeader(originalFromHeader, autoReplyAddr)
    : message.headers.get("reply-to") || originalFromHeader;
  const envelopeFromForResend = route.rewriteReplyAddress
    ? autoReplyAddr
    : activeRelayFrom;

  // Mode 1: RETAIN ENCRYPTION (optional)
  if (route.inboundMode === "retain_encryption") {
    const verifyResult =
      route.verifySender === false
        ? { status: "unsigned" as const }
        : await verifyInboundSignature({
            contentType,
            bodyBytes,
            senderEmail: senderForWkd,
            wkdOptions,
          });

    const alreadyEncrypted = detectEncryptedKind(contentType, bodyBytes) || (detectSmimeKind(contentType) === "enveloped" ? "smime" : null);
    if (alreadyEncrypted) {
      // Pass through already-encrypted mail untouched via Cloudflare Email Routing forward()
      const passHeaders = new Headers();
      passHeaders.set(
        "X-PGP-Relay-Action",
        `retain-passthrough-${alreadyEncrypted}`,
      );
      passHeaders.set("X-PGP-Decrypted", "false");
      passHeaders.set("X-PGP-Signature-Status", verifyResult.status);
      if (verifyResult.fingerprint) {
        passHeaders.set("X-PGP-Signer-Fingerprint", verifyResult.fingerprint);
      }
      await message.forward(route.destination, passHeaders);
      return;
    }

    // Plaintext inbound in retain_encryption mode -> encrypt to recipient's public key & deliver via Resend
    if (!route.publicKeyArmored) {
      throw new Error("retain_encryption mode requires PGP_PUBLIC_KEY");
    }
    const protectSubject = route.protectSubject ?? env.PROTECT_SUBJECT === "true";
    const protectedInnerHeaders = protectSubject
      ? [
          `Subject: ${sanitizeHeaderValue(originalSubject)}`,
          `From: ${sanitizeHeaderValue(originalFromHeader)}`,
          `To: ${sanitizeHeaderValue(message.to)}`,
        ]
      : [];

    const innerEntityBytes = buildInnerMimeEntityBytes(
      headerBytes,
      bodyBytes,
      protectedInnerHeaders,
    );
    const recipientPublicKey = await openpgp.readKey({
      armoredKey: route.publicKeyArmored,
    });
    const armoredCiphertext = await encryptBinaryPayload({
      payloadBytes: innerEntityBytes,
      recipientPublicKey,
    });

    const extraHeaders: Record<string, string> = {
      [RELAY_LOOP_HEADER]: "1",
      "X-PGP-Relay-Action": "retain-encrypted-inbound",
      "X-PGP-Decrypted": "false",
      "X-PGP-Signature-Status": verifyResult.status,
      "X-Original-From": message.from,
      "X-Original-To": message.to,
      ...(inboundThread.originalMessageId
        ? { "X-Original-Message-ID": inboundThread.originalMessageId }
        : {}),
    };
    if (verifyResult.fingerprint) {
      extraHeaders["X-PGP-Signer-Fingerprint"] = verifyResult.fingerprint;
    }

    const outerRawBytes = buildMultipartEncryptedEmailBytes({
      fromHeader: rewrittenFromHeader,
      toHeader: route.destination,
      replyToHeader: rewrittenReplyToHeader,
      subjectHeader: protectSubject ? "..." : originalSubject,
      dateHeader: message.headers.get("date") || new Date().toUTCString(),
      messageIdHeader: generateMessageId(activeInboundDomain),
      inReplyTo: inboundThread.inReplyTo,
      references: inboundThread.references,
      extraHeaders,
      armoredCiphertext,
    });

    const maxInboundRelayBytes =
      Number(env.MAX_INBOUND_RELAY_BYTES) || DEFAULT_MAX_INBOUND_RELAY_BYTES;
    if (outerRawBytes.byteLength > maxInboundRelayBytes) {
      message.setReject(
        `Inbound retained-encryption email (${outerRawBytes.byteLength} bytes) exceeds destination mailbox limit (${maxInboundRelayBytes} bytes)`,
      );
      return;
    }

    const retainIdemKey = (
      await sha256Hex(
        `inbound-retain:${route.destination}:${inboundThread.originalMessageId || message.from}:${message.rawSize}`,
      )
    ).slice(0, 32);

    await dispatchViaResend(
      {
        mailFrom: envelopeFromForResend,
        rcptTo: route.destination,
        rawMimeBytes: outerRawBytes,
        idempotencyKey: retainIdemKey,
      },
      env,
      deps,
    );
    return;
  }

  // Mode 2 & 3: DECRYPT & VERIFY (OpenPGP OR S/MIME) -> Plaintext OR Re-encrypt as S/MIME for Apple Mail
  const smimeKind = detectSmimeKind(contentType);
  let inboundResult: import("./types.js").InboundProcessResult;

  if (smimeKind) {
    const routeSmimeCertPem = route.smimeCertPem || env.SMIME_CERT_PEM;
    const routeSmimeKeyPem =
      getEnvStringSecret(env, route.smimePrivateKeySecret) ||
      route.smimePrivateKeyPem ||
      env.SMIME_PRIVATE_KEY_PEM;
    const smimeIdentity = routeSmimeCertPem
      ? getCachedSmimeIdentity(routeSmimeCertPem, routeSmimeKeyPem)
      : { certs: [], pkcs8: undefined };
    const trustedCaCerts = getCachedTrustedCaCerts(env.SMIME_TRUSTED_CA_PEM);

    try {
      inboundResult = await decryptAndVerifyInboundSmime({
        contentType,
        contentTransferEncoding: message.headers.get("content-transfer-encoding") || undefined,
        bodyBytes,
        senderEmail: senderForWkd,
        recipientCert: smimeIdentity.certs[0],
        recipientPrivateKeyPkcs8: smimeIdentity.pkcs8,
        trustedCaCerts,
        kv: env.PGP_ROUTING_KV,
      });
    } catch (primarySmimeErr) {
      const errText =
        primarySmimeErr instanceof Error ? primarySmimeErr.message : String(primarySmimeErr);
      const isDecryptErr = /decrypt|EnvelopedData|recipient|key/i.test(errText);
      const hasCustomSmimeRoute = Boolean(
        route.smimePrivateKeySecret ||
          (route.smimeCertPem && route.smimeCertPem !== env.SMIME_CERT_PEM),
      );
      const prevSmimeKeyPem =
        getEnvStringSecret(env, route.smimePrivateKeyPrevSecret) ||
        (!hasCustomSmimeRoute ? env.SMIME_PRIVATE_KEY_PEM_PREV : undefined);
      const prevSmimeCertPem =
        route.smimeCertPemPrev ||
        (!hasCustomSmimeRoute ? env.SMIME_CERT_PEM_PREV : undefined) ||
        routeSmimeCertPem;
      // Zero-downtime dual-key rotation: retry once with previous S/MIME key on decryption errors
      if (isDecryptErr && prevSmimeKeyPem && prevSmimeCertPem) {
        const prevCerts = parsePemCertificates(prevSmimeCertPem);
        const prevPkcs8 = parsePkcs8PrivateKeyPem(prevSmimeKeyPem);
        inboundResult = await decryptAndVerifyInboundSmime({
          contentType,
          contentTransferEncoding: message.headers.get("content-transfer-encoding") || undefined,
          bodyBytes,
          senderEmail: senderForWkd,
          recipientCert: prevCerts[0],
          recipientPrivateKeyPkcs8: prevPkcs8,
          trustedCaCerts,
          kv: env.PGP_ROUTING_KV,
        });
      } else {
        throw primarySmimeErr;
      }
    }

    // Record preferredProtocol="smime" in KV reply token so hitting Reply in Apple Mail auto-replies in S/MIME
    if (useShortToken && computedShortToken && env.PGP_ROUTING_KV) {
      await saveReplyTokenRecord(
        env.PGP_ROUTING_KV,
        computedShortToken,
        {
          targetTo: senderForWkd,
          senderDisplayName: originalFromHeader,
          preferredProtocol: "smime",
          ownerRoute: recipientBaseEmail,
          recipientAlias,
          relayDomain: activeInboundDomain,
          ...(inboundGroupCc.length > 0 ? { groupCc: inboundGroupCc } : {}),
          originalMessageId: inboundThread.originalMessageId,
          originalReferences: inboundThread.references,
          subject: inboundResult.restoredSubject || originalSubject,
          updatedAt: new Date().toISOString(),
        },
        Number(env.REPLY_TOKEN_TTL_SECONDS) || 7776000,
      );
    }
  } else {
    const privateKeyArmored =
      getEnvStringSecret(env, route.privateKeySecret) ||
      route.privateKeyArmored ||
      env.PGP_PRIVATE_KEY;
    if (!privateKeyArmored) {
      throw new Error("decrypt_to_plaintext mode requires PGP_PRIVATE_KEY");
    }
    const privateKey = await loadPrivateKey(
      privateKeyArmored,
      getEnvStringSecret(env, route.passphraseSecret) ??
        route.privateKeyPassphrase ??
        env.PGP_PRIVATE_KEY_PASSPHRASE,
    );

    try {
      inboundResult = await decryptAndVerifyInboundEmail({
        contentType,
        bodyBytes,
        senderEmail: senderForWkd,
        privateKey,
        verifySender: route.verifySender !== false,
        wkdOptions,
      });
    } catch (primaryPgpErr) {
      const errText =
        primaryPgpErr instanceof Error ? primaryPgpErr.message : String(primaryPgpErr);
      const isDecryptErr = /decrypt|session key|secret key|decryption/i.test(errText);
      const hasCustomPgpRoute = Boolean(
        route.privateKeySecret ||
          (route.privateKeyArmored && route.privateKeyArmored !== env.PGP_PRIVATE_KEY),
      );
      const prevPgpKeyArmored =
        getEnvStringSecret(env, route.privateKeyPrevSecret) ||
        (!hasCustomPgpRoute ? env.PGP_PRIVATE_KEY_PREV : undefined);
      const prevPgpPass =
        getEnvStringSecret(env, route.passphrasePrevSecret) ??
        (!hasCustomPgpRoute ? env.PGP_PRIVATE_KEY_PREV_PASSPHRASE : undefined);
      // Zero-downtime dual-key rotation: retry once with previous OpenPGP key on decryption errors
      if (isDecryptErr && prevPgpKeyArmored) {
        const prevKey = await loadPrivateKey(prevPgpKeyArmored, prevPgpPass);
        inboundResult = await decryptAndVerifyInboundEmail({
          contentType,
          bodyBytes,
          senderEmail: senderForWkd,
          privateKey: prevKey,
          verifySender: route.verifySender !== false,
          wkdOptions,
        });
      } else {
        throw primaryPgpErr;
      }
    }
  }

  // If unencrypted AND neither Reply-To rewriting nor banner injection is active, pass through via forward()
  if (
    !inboundResult.decrypted &&
    !route.rewriteReplyAddress &&
    !route.injectBanner
  ) {
    const forwardHeaders = new Headers();
    forwardHeaders.set("X-PGP-Relay-Action", inboundResult.mode);
    forwardHeaders.set("X-PGP-Decrypted", "false");
    forwardHeaders.set(
      "X-PGP-Signature-Status",
      inboundResult.verification.status,
    );
    if (inboundResult.verification.fingerprint) {
      forwardHeaders.set(
        "X-PGP-Signer-Fingerprint",
        inboundResult.verification.fingerprint,
      );
    }
    await message.forward(route.destination, forwardHeaders);
    return;
  }

  // Build plaintext MIME entity (either decrypted payload or original unencrypted entity)
  let plaintextEntityBytes = inboundResult.decrypted
    ? inboundResult.plaintextEntityBytes!
    : buildInnerMimeEntityBytes(headerBytes, bodyBytes);

  // TOFU fingerprint-drift tracking on verified inbound signatures
  if (
    env.PGP_ROUTING_KV &&
    inboundResult.verification.status === "valid" &&
    inboundResult.verification.fingerprint
  ) {
    const tofuKey = `tofu:${senderForWkd.toLowerCase()}`;
    const currentFp = inboundResult.verification.fingerprint.toUpperCase();
    const nowIso = new Date().toISOString();
    try {
      const prev = await env.PGP_ROUTING_KV.get<TofuRecord>(tofuKey, "json");
      if (prev && prev.fingerprint.toUpperCase() !== currentFp) {
        inboundResult.verification.tofuDrift = {
          previousFingerprint: prev.fingerprint,
          previousSeenAt: prev.lastSeenAt || prev.firstSeenAt,
          previousSource: prev.source,
        };
      }
      await env.PGP_ROUTING_KV.put(
        tofuKey,
        JSON.stringify({
          protocol: inboundResult.protocol ?? "pgp",
          fingerprint: currentFp,
          firstSeenAt: prev?.firstSeenAt ?? nowIso,
          lastSeenAt: nowIso,
          source: inboundResult.verification.wkdMethod,
        } satisfies TofuRecord),
      );
    } catch {
      // Non-fatal TOFU read/write error
    }
  }

  // v9.1/Proton Mail interop: opportunistically cache attached application/pgp-keys (.asc) matching sender
  // Requires either a verified inbound signature or passing Cloudflare DMARC/SPF+DKIM auth to prevent spoofed poisoning.
  const canTrustAttachedKey =
    inboundResult.verification.status === "valid" ||
    hasPassingOutboundAuth(message.headers);
  if (env.PGP_ROUTING_KV && senderForWkd && canTrustAttachedKey) {
    try {
      const attachedArmoredKeys = [
        ...extractAttachedPgpKeysFromMime(rawBytes),
        ...(inboundResult.decrypted && inboundResult.plaintextEntityBytes
          ? extractAttachedPgpKeysFromMime(inboundResult.plaintextEntityBytes)
          : []),
      ];
      for (const armored of attachedArmoredKeys) {
        const candidateKey = await openpgp.readKey({ armoredKey: armored });
        if (await candidateKey.isRevoked().catch(() => true)) continue;
        const candExp = await candidateKey.getExpirationTime().catch(() => null);
        if (candExp instanceof Date && candExp.getTime() < Date.now()) continue;
        if (!(await candidateKey.getEncryptionKey().catch(() => null))) continue;

        const keyEmails = candidateKey
          .getUserIDs()
          .map((uid) => parseEmailAddress(uid)?.normalized)
          .filter((e): e is string => Boolean(e));
        if (!keyEmails.includes(senderForWkd.toLowerCase())) continue;

        const cacheKey = `wkd:${senderForWkd.toLowerCase()}`;
        const existingBuf = await env.PGP_ROUTING_KV.get(cacheKey, "arrayBuffer");
        let allowCache = true;
        if (existingBuf && existingBuf.byteLength > 0) {
          try {
            const existingBytes = new Uint8Array(existingBuf);
            let existingKey: openpgp.Key;
            try {
              existingKey = await openpgp.readKey({ binaryKey: existingBytes });
            } catch {
              existingKey = await openpgp.readKey({
                armoredKey: new TextDecoder("utf-8").decode(existingBytes),
              });
            }
            const existingExp = await existingKey.getExpirationTime();
            const isExistingExpired =
              existingExp instanceof Date && existingExp.getTime() < Date.now();
            if (
              !isExistingExpired &&
              existingKey.getFingerprint() !== candidateKey.getFingerprint()
            ) {
              // Prevent mid-validity TOFU cache poisoning from untrusted attachment
              allowCache = false;
            }
          } catch {
            // Overwrite unreadable cache entry
          }
        }
        if (allowCache) {
          const binKey = candidateKey.write();
          await env.PGP_ROUTING_KV.put(
            cacheKey,
            binKey.buffer.slice(binKey.byteOffset, binKey.byteOffset + binKey.byteLength) as ArrayBuffer,
            { expirationTtl: 86400 * 30 },
          ).catch(() => {});
          await env.PGP_ROUTING_KV.delete(`wkd-miss:${senderForWkd.toLowerCase()}`).catch(
            () => {},
          );
        }
        break;
      }
    } catch {
      // Non-fatal: ignore malformed attached .asc keys
    }
  }

  // Inject visible inline PGP/WKD verification banner into text/plain & text/html parts
  // (raw binary/8bit attachments are never mutated)
  if (route.injectBanner) {
    plaintextEntityBytes = injectVerificationBannerBytes(plaintextEntityBytes, {
      decrypted: inboundResult.decrypted,
      verification: inboundResult.verification,
    });
  }

  const extraHeaders: Record<string, string> = {
    [RELAY_LOOP_HEADER]: "1",
    "X-PGP-Relay-Action": inboundResult.mode,
    "X-PGP-Decrypted": inboundResult.decrypted ? "true" : "false",
    "X-PGP-Signature-Status": inboundResult.verification.status,
    "X-Original-From": message.from,
    "X-Original-To": message.to,
    ...(inboundThread.originalMessageId
      ? { "X-Original-Message-ID": inboundThread.originalMessageId }
      : {}),
    ...(inboundResult.decrypted && message.headers.get("cc")
      ? { "X-PGP-Group-CC": sanitizeHeaderValue(message.headers.get("cc")!) }
      : {}),
  };
  if (inboundResult.verification.fingerprint) {
    extraHeaders["X-PGP-Signer-Fingerprint"] =
      inboundResult.verification.fingerprint;
  }
  if (inboundResult.verification.wkdMethod) {
    extraHeaders["X-PGP-WKD-Method"] = inboundResult.verification.wkdMethod;
  }

  let plaintextEmailBytes: Uint8Array;
  if (route.inboundMode === "reencrypt_smime") {
    // v8/security fix: fail closed when reencrypt_smime lacks a valid, unexpired, encryption-capable cert
    const targetSmimeCertPem = route.smimeCertPem || env.SMIME_CERT_PEM;
    if (!targetSmimeCertPem) {
      message.setReject(
        "reencrypt_smime mode requires SMIME_CERT_PEM (refusing silent plaintext fallback)",
      );
      return;
    }
    const userSmimeCert = getCachedSmimeIdentity(targetSmimeCertPem).certs[0];
    if (
      !userSmimeCert ||
      !isCertificateCurrentlyValid(userSmimeCert) ||
      !certSupportsEncryption(userSmimeCert)
    ) {
      message.setReject(
        "reencrypt_smime SMIME_CERT_PEM is invalid, expired, or non-encrypting (refusing silent plaintext fallback)",
      );
      return;
    }

    // Preserve Protected Subject confidentiality without duplicating an existing inner Subject header
    const subjectWasProtected =
      Boolean(inboundResult.restoredSubject) &&
      inboundResult.restoredSubject !== originalSubject;
    const innerSplitCheck = splitRawEmailBytes(plaintextEntityBytes);
    const alreadyHasInnerSubject = Boolean(
      innerSplitCheck.separator &&
        /^subject\s*:/im.test(new TextDecoder("latin1").decode(innerSplitCheck.headerBytes)),
    );
    const innerForSmime =
      subjectWasProtected && !alreadyHasInnerSubject
        ? new TextEncoder().encode(
            `Subject: ${sanitizeHeaderValue(inboundResult.restoredSubject!)}\r\n`,
          )
        : null;
    const smimePayloadBytes = innerForSmime
      ? (() => {
          const merged = new Uint8Array(
            innerForSmime.byteLength + plaintextEntityBytes.byteLength,
          );
          merged.set(innerForSmime, 0);
          merged.set(plaintextEntityBytes, innerForSmime.byteLength);
          return merged;
        })()
      : plaintextEntityBytes;

    const reencryptedDer = await encryptSmimeEnveloped({
      payloadBytes: smimePayloadBytes,
      recipientCert: userSmimeCert,
      cipher: "AES-CBC",
      rsaPadding: env.SMIME_RSA_PADDING,
    });
    extraHeaders["X-PGP-Relay-Action"] = `${inboundResult.mode}_reencrypted_smime`;
    plaintextEmailBytes = buildSmimeEnvelopedEmailBytes({
      fromHeader: rewrittenFromHeader,
      toHeader: route.destination,
      replyToHeader: rewrittenReplyToHeader,
      subjectHeader: subjectWasProtected
        ? originalSubject
        : inboundResult.restoredSubject || originalSubject,
      dateHeader: message.headers.get("date") || new Date().toUTCString(),
      messageIdHeader: generateMessageId(activeInboundDomain),
      inReplyTo: inboundThread.inReplyTo,
      references: inboundThread.references,
      extraHeaders,
      envelopedDer: reencryptedDer,
    });
  } else {
    plaintextEmailBytes = wrapEntityWithRfc5322Headers({
      fromHeader: rewrittenFromHeader,
      toHeader: route.destination,
      replyToHeader: rewrittenReplyToHeader,
      subjectHeader: inboundResult.restoredSubject || originalSubject,
      dateHeader: message.headers.get("date") || new Date().toUTCString(),
      messageIdHeader: generateMessageId(activeInboundDomain),
      inReplyTo: inboundThread.inReplyTo,
      references: inboundThread.references,
      extraHeaders,
      mimeEntityBytes: plaintextEntityBytes,
    });
  }

  const maxInboundRelayBytes =
    Number(env.MAX_INBOUND_RELAY_BYTES) || DEFAULT_MAX_INBOUND_RELAY_BYTES;
  if (plaintextEmailBytes.byteLength > maxInboundRelayBytes) {
    message.setReject(
      `Inbound relayed email (${plaintextEmailBytes.byteLength} bytes) exceeds destination mailbox limit (${maxInboundRelayBytes} bytes)`,
    );
    return;
  }

  const inboundIdemKey = (
    await sha256Hex(
      `inbound:${route.destination}:${inboundThread.originalMessageId || message.from}:${message.rawSize}`,
    )
  ).slice(0, 32);

  await dispatchViaResend(
    {
      mailFrom: envelopeFromForResend,
      rcptTo: route.destination,
      rawMimeBytes: plaintextEmailBytes,
      idempotencyKey: inboundIdemKey,
    },
    env,
    deps,
  );
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    // 1. Built-in OpenPGP Web Key Directory (WKD) server
    if (url.pathname.startsWith("/.well-known/openpgpkey/")) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return new Response("Method Not Allowed", { status: 405 });
      }
      return handleWkdServerRequest(request, env);
    }

    // 1b. Static Key-Card Landing Page & Direct Key Downloads (GET /, /key.asc, /smime.cer, /smime.pem)
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      (url.pathname === "/" ||
        url.pathname === "/key.asc" ||
        url.pathname === "/smime.cer" ||
        url.pathname === "/smime.pem" ||
        url.pathname === "/contact.vcf")
    ) {
      const hostDomain = url.hostname.toLowerCase();
      const domainCfg = getRelayDomainConfig(hostDomain, env);
      const cardEmail = domainCfg?.relayFrom || env.RELAY_FROM;
      const cardDomain = domainCfg?.domain || env.RELAY_DOMAIN;
      const publicCacheHeaders = {
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
      };

      if (url.pathname === "/key.asc") {
        if (!env.PGP_PUBLIC_KEY) {
          return new Response("PGP public key not configured", { status: 404 });
        }
        return new Response(env.PGP_PUBLIC_KEY, {
          status: 200,
          headers: {
            ...publicCacheHeaders,
            "Content-Type": "application/pgp-keys; charset=utf-8",
            "Content-Disposition": `attachment; filename="${cardDomain}-pgp.asc"`,
          },
        });
      }

      if (url.pathname === "/smime.pem") {
        if (!env.SMIME_CERT_PEM) {
          return new Response("S/MIME certificate not configured", { status: 404 });
        }
        return new Response(env.SMIME_CERT_PEM, {
          status: 200,
          headers: {
            ...publicCacheHeaders,
            "Content-Type": "application/x-pem-file; charset=utf-8",
            "Content-Disposition": `attachment; filename="${cardDomain}-smime.pem"`,
          },
        });
      }

      if (url.pathname === "/smime.cer") {
        if (!env.SMIME_CERT_PEM) {
          return new Response("S/MIME certificate not configured", { status: 404 });
        }
        const leafCert = getCachedSmimeIdentity(env.SMIME_CERT_PEM).certs[0];
        if (!leafCert) {
          return new Response("Invalid S/MIME certificate", { status: 500 });
        }
        const der = certToDer(leafCert);
        return new Response(
          der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength) as ArrayBuffer,
          {
            status: 200,
            headers: {
              ...publicCacheHeaders,
              "Content-Type": "application/pkix-cert",
              "Content-Disposition": `attachment; filename="${cardDomain}-smime.cer"`,
            },
          },
        );
      }

      if (url.pathname === "/contact.vcf") {
        const vcardLines = [
          "BEGIN:VCARD",
          "VERSION:4.0",
          `FN:${cardEmail}`,
          `EMAIL;TYPE=INTERNET,PREF:${cardEmail}`,
          `URL:https://${cardDomain}/`,
          ...(env.PGP_PUBLIC_KEY
            ? [`KEY;MEDIATYPE=application/pgp-keys:https://${cardDomain}/key.asc`]
            : []),
          ...(env.SMIME_CERT_PEM
            ? [`KEY;MEDIATYPE=application/pkix-cert:https://${cardDomain}/smime.cer`]
            : []),
          "END:VCARD",
          "",
        ].join("\r\n");
        return new Response(vcardLines, {
          status: 200,
          headers: {
            ...publicCacheHeaders,
            "Content-Type": "text/vcard; charset=utf-8",
            "Content-Disposition": `attachment; filename="${cardDomain}.vcf"`,
          },
        });
      }

      // GET / -> Zero-JS static HTML key-card page
      let pgpFp = "Not configured";
      let pgpUids: string[] = [];
      let pgpExp = "No expiry";
      if (env.PGP_PUBLIC_KEY) {
        try {
          const info = await getCachedPublicKeyInfo(env.PGP_PUBLIC_KEY);
          pgpFp = info.fingerprint.replace(/(.{4})/g, "$1 ").trim();
          pgpUids = info.userIds;
          pgpExp = info.expirationDate
            ? info.expirationDate.toISOString().slice(0, 10)
            : "No expiry";
        } catch {
          pgpFp = "Parse error";
        }
      }

      const esc = (s: string) =>
        s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

      let smimeSection = "";
      if (env.SMIME_CERT_PEM) {
        try {
          const leaf = getCachedSmimeIdentity(env.SMIME_CERT_PEM).certs[0];
          if (leaf) {
            const thumb = (await getCertificateThumbprintSha256(leaf))
              .replace(/(.{4})/g, "$1 ")
              .trim();
            const emails = extractCertificateEmails(leaf);
            const validTo = leaf.notAfter?.value?.toISOString().slice(0, 10) ?? "Unknown";
            smimeSection = `
    <section class="card">
      <h2>S/MIME X.509 Certificate</h2>
      <p class="label">SHA-256 Thumbprint</p>
      <code>${esc(thumb)}</code>
      <p class="meta">Addresses: ${esc(emails.join(", ") || cardEmail)} · Valid until: ${esc(validTo)}</p>
      <div class="actions">
        <a class="btn" href="/smime.cer">Download .cer (Apple Mail / Outlook)</a>
        <a class="btn secondary" href="/smime.pem">Download .pem</a>
      </div>
    </section>`;
          }
        } catch {
          // Omit S/MIME section on parse error
        }
      }

      const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta name="color-scheme" content="light dark"/>
<title>Encrypted Email Keys — ${esc(cardEmail)}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 680px; margin: 2.5rem auto; padding: 0 1.25rem; line-height: 1.55; }
  h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
  h2 { font-size: 1.05rem; margin: 0 0 0.5rem 0; }
  .sub { opacity: 0.78; margin-top: 0; }
  .card { border: 1px solid rgba(128,128,128,0.3); border-radius: 10px; padding: 1.1rem 1.25rem; margin: 1.1rem 0; background: rgba(128,128,128,0.06); }
  .label { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; opacity: 0.7; margin: 0.5rem 0 0.2rem; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.86rem; word-break: break-all; }
  pre { padding: 0.75rem; border-radius: 6px; background: rgba(128,128,128,0.12); overflow-x: auto; }
  .meta { font-size: 0.88rem; opacity: 0.82; }
  .actions { display: flex; flex-wrap: wrap; gap: 0.6rem; margin-top: 0.85rem; }
  .btn { display: inline-block; padding: 0.48rem 0.85rem; border-radius: 6px; text-decoration: none; font-weight: 600; font-size: 0.88rem; background: #15803d; color: #ffffff; }
  .btn.secondary { background: rgba(128,128,128,0.2); color: inherit; }
</style>
</head>
<body>
  <h1>${esc(cardEmail)}</h1>
  <p class="sub">Encrypted Email Key Card · OpenPGP (WKD / DANE) &amp; S/MIME</p>
  <section class="card">
    <h2>OpenPGP Public Key</h2>
    <p class="label">Fingerprint</p>
    <code>${esc(pgpFp)}</code>
    <p class="meta">User IDs: ${esc(pgpUids.join(", ") || cardEmail)} · Expires: ${esc(pgpExp)}</p>
    <div class="actions">
      <a class="btn" href="/key.asc">Download OpenPGP Key (.asc)</a>
      <a class="btn secondary" href="/contact.vcf">Save Contact (.vcf)</a>
      <a class="btn secondary" href="mailto:${esc(cardEmail)}">Email ${esc(cardEmail)}</a>
    </div>
    <p class="label">Import via GPG (WKD)</p>
    <pre>gpg --locate-external-keys ${esc(cardEmail)}</pre>
  </section>${smimeSection}
</body>
</html>`;
      return new Response(html, {
        status: 200,
        headers: {
          ...publicCacheHeaders,
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        },
      });
    }

    // 2. Dual-Mode /health Self-Diagnostics
    //    - Unauthenticated: minimal status only (zero metadata leak)
    //    - Bearer OUTBOUND_API_TOKEN: full secret presence, KV check, key/cert expiry, and recent DLQ count
    if (url.pathname === "/health" && request.method === "GET") {
      const authHeader = request.headers.get("authorization") || "";
      const isAuthed = Boolean(
        env.OUTBOUND_API_TOKEN &&
          (await timingSafeEqualString(authHeader, `Bearer ${env.OUTBOUND_API_TOKEN}`)),
      );

      let pgpOk = false;
      let pgpDiag: Record<string, unknown> = { configured: false };
      if (env.PGP_PUBLIC_KEY) {
        try {
          const info = await getCachedPublicKeyInfo(env.PGP_PUBLIC_KEY);
          const daysRemaining = info.expirationDate
            ? Math.floor((info.expirationDate.getTime() - Date.now()) / 86400000)
            : null;
          pgpOk = !info.revoked && (daysRemaining === null || daysRemaining > 0);
          pgpDiag = {
            configured: true,
            fingerprint: info.fingerprint,
            userIds: info.userIds,
            expiresAt: info.expirationDate?.toISOString() ?? null,
            daysRemaining,
            revoked: info.revoked,
          };
        } catch {
          pgpDiag = { configured: true, error: "parse_failed" };
        }
      }

      let smimeDiag: Record<string, unknown> = { configured: false };
      let smimeOk = true;
      if (env.SMIME_CERT_PEM) {
        try {
          const leaf = getCachedSmimeIdentity(env.SMIME_CERT_PEM).certs[0];
          if (leaf) {
            const valid = isCertificateCurrentlyValid(leaf);
            const notAfter = leaf.notAfter?.value ?? null;
            const daysRemaining = notAfter
              ? Math.floor((notAfter.getTime() - Date.now()) / 86400000)
              : null;
            smimeOk = valid;
            smimeDiag = {
              configured: true,
              valid,
              thumbprintSha256: await getCertificateThumbprintSha256(leaf),
              notAfter: notAfter?.toISOString() ?? null,
              daysRemaining,
            };
          } else {
            smimeOk = false;
            smimeDiag = { configured: true, error: "empty_pem" };
          }
        } catch {
          smimeOk = false;
          smimeDiag = { configured: true, error: "parse_failed" };
        }
      }

      const healthy = Boolean(
        env.RESEND_API_KEY && env.PGP_PRIVATE_KEY && pgpOk && smimeOk,
      );

      if (!isAuthed) {
        return Response.json(
          {
            ok: healthy,
            status: healthy ? "ok" : "degraded",
            service: "pgp-email-router",
            relayDomain: env.RELAY_DOMAIN,
          },
          { status: healthy ? 200 : 503 },
        );
      }

      let kvReadable = false;
      let recentDlqCount = 0;
      let dlqTruncated = false;
      if (env.PGP_ROUTING_KV) {
        try {
          const dlq = await env.PGP_ROUTING_KV.list({ prefix: "__ops:dlq:", limit: 50 });
          kvReadable = true;
          recentDlqCount = dlq.keys.length;
          dlqTruncated = !dlq.list_complete;
        } catch {
          kvReadable = false;
        }
      }
      const authedHealthy = healthy && (!env.PGP_ROUTING_KV || kvReadable);

      return Response.json(
        {
          ok: authedHealthy,
          status: authedHealthy ? "ok" : "degraded",
          service: "pgp-email-router",
          version: "1.1.0",
          relayDomain: env.RELAY_DOMAIN,
          inboundMode: env.INBOUND_MODE || "decrypt_to_plaintext",
          outboundTransport: "resend-smtps",
          secrets: {
            RESEND_API_KEY: Boolean(env.RESEND_API_KEY),
            RESEND_WEBHOOK_SECRET: Boolean(env.RESEND_WEBHOOK_SECRET),
            PGP_PUBLIC_KEY: Boolean(env.PGP_PUBLIC_KEY),
            PGP_PRIVATE_KEY: Boolean(env.PGP_PRIVATE_KEY),
            SMIME_CERT_PEM: Boolean(env.SMIME_CERT_PEM),
            SMIME_PRIVATE_KEY_PEM: Boolean(env.SMIME_PRIVATE_KEY_PEM),
            OUTBOUND_API_TOKEN: Boolean(env.OUTBOUND_API_TOKEN),
          },
          kvBound: Boolean(env.PGP_ROUTING_KV),
          kvReadable,
          recentDlqCount,
          dlqTruncated,
          pgp: pgpDiag,
          smime: smimeDiag,
        },
        { status: authedHealthy ? 200 : 503 },
      );
    }

    // 3. Optional Authenticated Outbound PGP HTTP API: POST /send
    if (url.pathname === "/send" && request.method === "POST") {
      if (!env.OUTBOUND_API_TOKEN) {
        return Response.json(
          { error: "Outbound HTTP API is disabled (OUTBOUND_API_TOKEN not set)" },
          { status: 503 },
        );
      }

      const authHeader = request.headers.get("authorization") || "";
      const expected = `Bearer ${env.OUTBOUND_API_TOKEN}`;
      if (!(await timingSafeEqualString(authHeader, expected))) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }

      let body: OutboundSendRequest;
      try {
        body = (await request.json()) as OutboundSendRequest;
        delete (body as Partial<OutboundSendRequest>).rawMimeEntityBytes;
      } catch {
        return Response.json({ error: "Invalid JSON body" }, { status: 400 });
      }

      const toCheck = Array.isArray(body.to) ? body.to : body.to ? [body.to] : [];
      if (toCheck.length === 0 || !toCheck.every((addr) => Boolean(parseEmailAddress(addr)))) {
        return Response.json(
          { error: "Valid 'to' email address is required" },
          { status: 400 },
        );
      }
      if (!body.text && !body.html && !body.rawMimeEntityBase64) {
        return Response.json(
          {
            error:
              "Provide at least one of 'text', 'html', or 'rawMimeEntityBase64'",
          },
          { status: 400 },
        );
      }

      try {
        const result = await processOutboundEmail(body, env);
        return Response.json({ ok: true, ...result }, { status: 200 });
      } catch (err) {
        if (err instanceof OutboundKeyNotFoundError) {
          return Response.json({ error: err.message }, { status: 422 });
        }
        return Response.json(
          { error: err instanceof Error ? err.message : String(err) },
          { status: 500 },
        );
      }
    }


    // 4. Protected KV Management Endpoint: /admin/kv (Bearer OUTBOUND_API_TOKEN)
    if (url.pathname === "/admin/kv" || url.pathname.startsWith("/admin/kv/")) {
      if (!env.OUTBOUND_API_TOKEN) {
        return Response.json(
          { error: "Admin KV API is disabled (OUTBOUND_API_TOKEN not set)" },
          { status: 503 },
        );
      }
      const authHeader = request.headers.get("authorization") || "";
      const expected = `Bearer ${env.OUTBOUND_API_TOKEN}`;
      if (!(await timingSafeEqualString(authHeader, expected))) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
      if (!env.PGP_ROUTING_KV) {
        return Response.json(
          { error: "PGP_ROUTING_KV namespace is not bound" },
          { status: 503 },
        );
      }

      let subPath: string;
      try {
        subPath = decodeURIComponent(
          url.pathname.slice("/admin/kv".length).replace(/^\//, ""),
        );
      } catch {
        return Response.json({ error: "Malformed URL encoding in KV key" }, { status: 400 });
      }

      const ALLOWED_KV_PREFIXES = [
        "key:",
        "wkd:",
        "wkd-miss:",
        "wkd-hash:",
        "smime-cert:",
        "smime-miss:",
        "policy:",
        "route:",
        "sender:",
        "reply:",
        "tofu:",
        "autocrypt:",
        "__ops:",
      ];
      const hasAllowedKvPrefix = (k: string): boolean =>
        ALLOWED_KV_PREFIXES.some((pfx) => k.startsWith(pfx));

      // GET /admin/kv?prefix=reply: -> list active keys
      if (request.method === "GET" && !subPath) {
        const prefix = url.searchParams.get("prefix") || undefined;
        if (
          prefix &&
          !ALLOWED_KV_PREFIXES.some(
            (pfx) => prefix.startsWith(pfx) || pfx.startsWith(prefix),
          )
        ) {
          return Response.json({ error: "Unsupported KV list prefix" }, { status: 400 });
        }
        const listed = await env.PGP_ROUTING_KV.list({ prefix, limit: 100 });
        return Response.json({
          ok: true,
          prefix: prefix ?? "",
          count: listed.keys.length,
          truncated: !listed.list_complete,
          keys: listed.keys.map((k) => ({
            name: k.name,
            expiration: k.expiration ?? null,
          })),
        });
      }

      // GET /admin/kv/<key> -> inspect specific entry
      if (request.method === "GET" && subPath) {
        if (!hasAllowedKvPrefix(subPath)) {
          return Response.json({ error: "Unsupported KV key prefix" }, { status: 400 });
        }
        if (subPath.startsWith("reply:") || subPath.startsWith("route:")) {
          const val = await env.PGP_ROUTING_KV.get<Record<string, unknown>>(subPath, "json");
          if (!val) return Response.json({ error: "Not found" }, { status: 404 });
          if (subPath.startsWith("route:")) {
            const redacted = { ...val };
            if (redacted.privateKeyArmored) redacted.privateKeyArmored = "[REDACTED]";
            if (redacted.privateKeyPassphrase) redacted.privateKeyPassphrase = "[REDACTED]";
            if (redacted.smimePrivateKeyPem) redacted.smimePrivateKeyPem = "[REDACTED]";
            return Response.json({ ok: true, key: subPath, value: redacted });
          }
          return Response.json({ ok: true, key: subPath, value: val });
        }
        const buf = await env.PGP_ROUTING_KV.get(subPath, "arrayBuffer");
        if (!buf) return Response.json({ error: "Not found" }, { status: 404 });
        return Response.json({
          ok: true,
          key: subPath,
          byteLength: buf.byteLength,
          preview: new TextDecoder("utf-8", { fatal: false })
            .decode(new Uint8Array(buf).subarray(0, 120)),
        });
      }

      // PUT /admin/kv/key/<email> -> validate & pin OpenPGP public key
      if (request.method === "PUT" && subPath.startsWith("key/")) {
        const email = parseEmailAddress(subPath.slice(4))?.normalized;
        if (!email) {
          return Response.json({ error: "Invalid email" }, { status: 400 });
        }
        const armored = await request.text();
        try {
          const key = await openpgp.readKey({ armoredKey: armored });
          const binary = key.write();
          await env.PGP_ROUTING_KV.put(
            `key:${email}`,
            binary.buffer.slice(binary.byteOffset, binary.byteOffset + binary.byteLength) as ArrayBuffer,
          );
          await env.PGP_ROUTING_KV.delete(`wkd-miss:${email}`).catch(() => {});
          return Response.json({
            ok: true,
            key: `key:${email}`,
            fingerprint: key.getFingerprint().toUpperCase(),
          });
        } catch (err) {
          return Response.json(
            { error: `Invalid OpenPGP public key: ${err instanceof Error ? err.message : String(err)}` },
            { status: 400 },
          );
        }
      }

      // PUT /admin/kv/smime-cert/<email> -> validate & pin X.509 S/MIME cert PEM
      if (request.method === "PUT" && subPath.startsWith("smime-cert/")) {
        const email = parseEmailAddress(subPath.slice("smime-cert/".length))?.normalized;
        if (!email) {
          return Response.json({ error: "Invalid email" }, { status: 400 });
        }
        const pem = await request.text();
        try {
          const certs = parsePemCertificates(pem);
          if (certs.length === 0) throw new Error("No PEM certificate block found");
          await env.PGP_ROUTING_KV.put(`smime-cert:${email}`, pem);
          await env.PGP_ROUTING_KV.delete(`smime-miss:${email}`).catch(() => {});
          return Response.json({
            ok: true,
            key: `smime-cert:${email}`,
            certCount: certs.length,
          });
        } catch (err) {
          return Response.json(
            { error: `Invalid S/MIME certificate PEM: ${err instanceof Error ? err.message : String(err)}` },
            { status: 400 },
          );
        }
      }

      // PUT /admin/kv/policy/<email-or-@domain> -> set CorrespondentPolicy JSON
      if (request.method === "PUT" && subPath.startsWith("policy/")) {
        const target = subPath.slice("policy/".length).trim().toLowerCase();
        if (!target || (!target.startsWith("@") && !parseEmailAddress(target))) {
          return Response.json({ error: "Invalid email or @domain target" }, { status: 400 });
        }
        try {
          const policy = (await request.json()) as CorrespondentPolicy;
          await env.PGP_ROUTING_KV.put(`policy:${target}`, JSON.stringify(policy));
          return Response.json({ ok: true, key: `policy:${target}`, policy });
        } catch {
          return Response.json({ error: "Invalid JSON policy body" }, { status: 400 });
        }
      }

      // PUT /admin/kv/route/<email> -> set RecipientRouteConfig JSON (household/multi-user onboarding)
      if (request.method === "PUT" && subPath.startsWith("route/")) {
        const parsedRouteEmail = parseEmailAddress(subPath.slice("route/".length));
        if (!parsedRouteEmail) {
          return Response.json({ error: "Invalid route email" }, { status: 400 });
        }
        const email = parsedRouteEmail.normalized;
        try {
          const routeCfg = (await request.json()) as RecipientRouteConfig;
          if (!routeCfg.destination || !parseEmailAddress(routeCfg.destination)) {
            return Response.json({ error: "Valid route.destination email is required" }, { status: 400 });
          }
          const secretFields = [
            routeCfg.privateKeySecret,
            routeCfg.passphraseSecret,
            routeCfg.smimePrivateKeySecret,
            routeCfg.privateKeyPrevSecret,
            routeCfg.passphrasePrevSecret,
            routeCfg.smimePrivateKeyPrevSecret,
          ];
          for (const sf of secretFields) {
            if (sf !== undefined && !isAllowedRouteSecretName(sf)) {
              return Response.json(
                { error: `Invalid or reserved secret name in route config: ${sf}` },
                { status: 400 },
              );
            }
          }
          if (routeCfg.publicKeyArmored) {
            try {
              await openpgp.readKey({ armoredKey: routeCfg.publicKeyArmored });
            } catch {
              return Response.json(
                { error: "Invalid OpenPGP publicKeyArmored in route config" },
                { status: 400 },
              );
            }
          }
          for (const pemField of ["smimeCertPem", "smimeCertPemPrev"] as const) {
            const pemVal = routeCfg[pemField];
            if (pemVal) {
              try {
                if (parsePemCertificates(pemVal).length === 0) {
                  throw new Error("No PEM certificate found");
                }
              } catch {
                return Response.json(
                  { error: `Invalid ${pemField} in route config` },
                  { status: 400 },
                );
              }
            }
          }
          await env.PGP_ROUTING_KV.put(`route:${email}`, JSON.stringify(routeCfg));
          // Maintain secondary WKD hash index so clients omitting ?l=<local> still discover household keys
          const wkdHash = await computeWkdHash(parsedRouteEmail.localPart);
          if (routeCfg.publicKeyArmored) {
            await env.PGP_ROUTING_KV.put(
              `wkd-hash:${parsedRouteEmail.domain}:${wkdHash}`,
              email,
            ).catch(() => {});
          } else {
            await env.PGP_ROUTING_KV.delete(
              `wkd-hash:${parsedRouteEmail.domain}:${wkdHash}`,
            ).catch(() => {});
          }
          return Response.json({ ok: true, key: `route:${email}` });
        } catch {
          return Response.json({ error: "Invalid JSON route body" }, { status: 400 });
        }
      }

      // PUT /admin/kv/sender/<from-email> -> map household sender to their route:<relay-email>
      if (request.method === "PUT" && subPath.startsWith("sender/")) {
        const senderEmail = parseEmailAddress(subPath.slice("sender/".length))?.normalized;
        if (!senderEmail) {
          return Response.json({ error: "Invalid sender email" }, { status: 400 });
        }
        const routeTarget = (await request.text()).trim().toLowerCase();
        const targetEmail = parseEmailAddress(routeTarget.replace(/^route:/, ""))?.normalized;
        if (!targetEmail) {
          return Response.json({ error: "Valid target route email is required" }, { status: 400 });
        }
        const cleanVal = `route:${targetEmail}`;
        await env.PGP_ROUTING_KV.put(`sender:${senderEmail}`, cleanVal);
        return Response.json({ ok: true, key: `sender:${senderEmail}`, value: cleanVal });
      }

      // DELETE /admin/kv/<key> -> remove mapping or pinned key
      if (request.method === "DELETE" && subPath) {
        if (!hasAllowedKvPrefix(subPath)) {
          return Response.json({ error: "Unsupported KV key prefix" }, { status: 400 });
        }
        await env.PGP_ROUTING_KV.delete(subPath);
        if (subPath.startsWith("route:")) {
          const parsedDel = parseEmailAddress(subPath.slice("route:".length));
          if (parsedDel) {
            const wkdHash = await computeWkdHash(parsedDel.localPart);
            await env.PGP_ROUTING_KV.delete(
              `wkd-hash:${parsedDel.domain}:${wkdHash}`,
            ).catch(() => {});
          }
        }
        return Response.json({ ok: true, deleted: subPath });
      }

      return Response.json({ error: "Method Not Allowed" }, { status: 405 });
    }

    // 5. Resend Async Bounce/Failure Webhook: POST /webhooks/resend (Svix HMAC-SHA256 verified)
    if (url.pathname === "/webhooks/resend" && request.method === "POST") {
      if (!env.RESEND_WEBHOOK_SECRET) {
        return Response.json(
          { error: "Resend webhook is disabled (RESEND_WEBHOOK_SECRET not set)" },
          { status: 503 },
        );
      }
      const contentLen = Number(request.headers.get("content-length") || "0");
      if (contentLen > 262144) {
        return Response.json({ error: "Webhook payload too large" }, { status: 413 });
      }
      const rawBody = await request.text();
      if (new TextEncoder().encode(rawBody).byteLength > 262144) {
        return Response.json({ error: "Webhook payload too large" }, { status: 413 });
      }
      const sigCheck = await verifySvixSignature(
        rawBody,
        request.headers,
        env.RESEND_WEBHOOK_SECRET,
      );
      if (!sigCheck.valid) {
        return Response.json({ error: sigCheck.reason || "Invalid signature" }, { status: 400 });
      }

      let payload: {
        type?: string;
        data?: {
          to?: string[];
          subject?: string;
          email_id?: string;
          reason?: string;
          bounce?: { type?: string; subType?: string; message?: string };
          failed?: { reason?: string };
        };
      };
      try {
        payload = JSON.parse(rawBody) as typeof payload;
      } catch {
        return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
      }

      // 48h dedup via svix-id (recorded only after valid JSON parse)
      if (sigCheck.svixId && env.PGP_ROUTING_KV) {
        const whKey = `wh:${sigCheck.svixId}`;
        const seen = await env.PGP_ROUTING_KV.get(whKey).catch(() => null);
        if (seen) {
          return Response.json({ ok: true, duplicate: true });
        }
        await env.PGP_ROUTING_KV
          .put(whKey, "1", { expirationTtl: 172800 })
          .catch(() => {});
      }

      const eventType = payload.type || "";
      const alertEvents = new Set([
        "email.bounced",
        "email.failed",
        "email.suppressed",
        "email.complained",
      ]);
      if (alertEvents.has(eventType)) {
        const recipients = (payload.data?.to ?? []).join(", ") || "unknown";
        const subj = payload.data?.subject || "(unknown subject)";
        const diag =
          payload.data?.bounce?.message ||
          payload.data?.bounce?.subType ||
          payload.data?.failed?.reason ||
          payload.data?.reason ||
          eventType;
        _ctx.waitUntil(
          (async () => {
            await recordMetadataDlq(env.PGP_ROUTING_KV, {
              direction: "outbound",
              protocol: "resend_webhook",
              errorCode: eventType,
              messageId: payload.data?.email_id,
            });
            // Prevent bounce loops when a gateway failure DSN itself bounces
            if (!subj.startsWith("[PGP-GW FAIL]")) {
              await sendOwnerFailureDsn({
                env,
                reason: `Async Resend ${eventType}: ${diag}`,
                targetTo: recipients,
                originalSubject: subj,
                originalMessageId: payload.data?.email_id,
                remediationHint:
                  "Check recipient address or Resend Suppression List to protect account deliverability.",
              });
            }
          })(),
        );
      }

      return Response.json({ ok: true, eventType });
    }

    return new Response("Not Found", { status: 404 });
  },

  async email(
    message: ForwardableEmailMessage,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    await handleEmailEvent(message, env, ctx);
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    ctx.waitUntil(runScheduledExpiryCheck(env));
  },
} satisfies ExportedHandler<Env>;
