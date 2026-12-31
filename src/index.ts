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
  generateMessageId,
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
  type SmtpSendParams,
} from "./resend.js";
import {
  buildSmimeEnvelopedEmailBytes,
  buildSmimeMultipartSignedEntityBytes,
  decryptAndVerifyInboundSmime,
  detectSmimeKind,
  discoverSmimeCertificate,
  encryptSmimeEnveloped,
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
  Env,
  InboundMode,
  OutboundSendRequest,
  RecipientRouteConfig,
  ReplyTokenRecord,
} from "./types.js";
import {
  cacheAutocryptKeyFromHeaders,
  discoverPublicKeyViaWkd,
  handleWkdServerRequest,
  parseDiscoveryOrder,
  parseEmailAddress,
} from "./wkd.js";

const DEFAULT_MAX_RAW_BYTES = 18 * 1024 * 1024;
const RELAY_LOOP_HEADER = "X-PGP-Relay";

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

function timingSafeEqualString(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const aBytes = enc.encode(a);
  const bBytes = enc.encode(b);
  if (aBytes.byteLength !== bBytes.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.byteLength; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

/**
 * Checks Cloudflare's Authentication-Results header to ensure the sender
 * passed DMARC (or both SPF and DKIM) before allowing email-triggered outbound relay.
 */
export function hasPassingOutboundAuth(headers: Headers): boolean {
  const authResults = (headers.get("authentication-results") || "").toLowerCase();
  if (!authResults) return false;
  if (/\bdmarc=pass\b/.test(authResults)) return true;
  if (/\bspf=pass\b/.test(authResults) && /\bdkim=pass\b/.test(authResults)) {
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
} | null> {
  const parsedTo = parseEmailAddress(message.to);
  if (!parsedTo || parsedTo.domain !== env.RELAY_DOMAIN.toLowerCase()) {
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
          reason: `Unknown or expired short reply token r+${token}@${env.RELAY_DOMAIN}`,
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

  const allowed = (env.ALLOWED_OUTBOUND_SENDERS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const senderNormalized =
    parseEmailAddress(message.from)?.normalized ?? message.from.toLowerCase();

  if (!allowed.includes(senderNormalized)) {
    return {
      targetTo,
      targetToList,
      targetCcList,
      protocolOverride,
      authorized: false,
      reason: `Sender ${senderNormalized} is not in ALLOWED_OUTBOUND_SENDERS`,
    };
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

  if (env.PGP_ROUTING_KV) {
    const exact = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
      `route:${normalized}`,
      "json",
    );
    if (exact) {
      return { ...defaults, ...exact };
    }

    if (parsed && parsed.localPart.includes("+")) {
      const baseLocal = parsed.localPart.split("+")[0];
      const baseRoute = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
        `route:${baseLocal}@${parsed.domain}`,
        "json",
      );
      if (baseRoute) {
        return { ...defaults, ...baseRoute };
      }
    }
  }

  let destination = env.DEFAULT_DESTINATION;
  if (parsed && env.INBOUND_TARGET_DOMAIN && parsed.localPart !== "pgp-relay") {
    const baseLocal = parsed.localPart.split("+")[0];
    destination = `${baseLocal}@${env.INBOUND_TARGET_DOMAIN.toLowerCase()}`;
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
  for (const r of [...toList, ...ccList]) {
    if (!allRecipients.includes(r)) allRecipients.push(r);
  }
  const sharedMessageId = req.messageId || generateMessageId(env.RELAY_DOMAIN);
  const toHeaderValue = toList.join(", ");
  const ccHeaderValue = ccList.length > 0 ? ccList.join(", ") : undefined;

  // For multi-recipient group threads (multiple To: or any Cc:), encrypt & deliver per recipient
  // so heterogeneous PGP + S/MIME recipients each receive valid ciphertext in the same group thread.
  if (allRecipients.length > 1) {
    let lastRes: {
      protocol: "pgp" | "smime";
      mode: "encrypted_and_signed" | "encrypted_only" | "signed_only" | "plaintext";
      wkdStatus: string;
      wkdMethod?: string;
      messageId: string;
    } | null = null;
    for (const singleRcpt of allRecipients) {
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
  const protocolPref = req.protocol ?? env.OUTBOUND_PROTOCOL ?? "auto";
  const hasSmimeIdentity = Boolean(env.SMIME_CERT_PEM && env.SMIME_PRIVATE_KEY_PEM);
  const shouldSign = req.sign ?? Boolean(env.PGP_PRIVATE_KEY || hasSmimeIdentity);
  const shouldEncrypt = req.encrypt ?? true;
  const requireEncryption =
    req.requireEncryption ?? env.OUTBOUND_REQUIRE_ENCRYPTION === "true";
  const protectSubject = req.protectSubject ?? env.PROTECT_SUBJECT === "true";

  // 0. S/MIME Outbound Path (when protocol is "smime", OR "auto" finds an S/MIME cert via override/KV/DANE SMIMEA)
  const trySmime =
    protocolPref === "smime" ||
    Boolean(req.recipientSmimeCertPem) ||
    (protocolPref === "auto" && hasSmimeIdentity);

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
        !env.PGP_PRIVATE_KEY &&
        hasSmimeIdentity);

    if (useSmimeForMessage) {
      if (!recipientSmimeCert && requireEncryption && protocolPref === "smime") {
        throw new OutboundKeyNotFoundError(
          `No S/MIME certificate found (KV or DANE SMIMEA) for ${toAddress} and encryption is required`,
        );
      }

      if (recipientSmimeCert || protocolPref === "smime") {
        const innerEntityBytes = req.rawMimeEntityBase64
          ? base64ToBytes(req.rawMimeEntityBase64)
          : buildStructuredMimeEntityBytes({
              text: req.text,
              html: req.html,
              attachments: req.attachments,
            });

        const messageId = req.messageId;
        const dateHeader = new Date().toUTCString();
        const outboundReplyTo = req.replyTo || fromAddress;
        const smimeCerts = env.SMIME_CERT_PEM
          ? parsePemCertificates(env.SMIME_CERT_PEM)
          : [];
        const signerCert = smimeCerts[0];
        const chainCerts = smimeCerts.slice(1);
        const signerPkcs8 = env.SMIME_PRIVATE_KEY_PEM
          ? parsePkcs8PrivateKeyPem(env.SMIME_PRIVATE_KEY_PEM)
          : undefined;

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

        await dispatchViaResend(
          {
            mailFrom: fromAddress,
            rcptTo: toAddress,
            rawMimeBytes: finalRawBytes,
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
      const wkdResult = await discoverPublicKeyViaWkd(toAddress, {
        kv: env.PGP_ROUTING_KV,
        cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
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

  // 2. Load private signing key
  let signingKey: openpgp.PrivateKey | undefined;
  if (shouldSign) {
    if (!env.PGP_PRIVATE_KEY) {
      throw new Error(
        "Signing requested but PGP_PRIVATE_KEY secret is not configured",
      );
    }
    signingKey = await loadPrivateKey(
      env.PGP_PRIVATE_KEY,
      env.PGP_PRIVATE_KEY_PASSPHRASE,
    );
  }

  // 3. Build binary-safe inner MIME entity
  const protectedHeaders =
    recipientKey && protectSubject
      ? [
          `Subject: ${subject}`,
          `From: ${fromAddress}`,
          `To: ${toAddress}`,
        ]
      : undefined;

  const innerEntityBytes = req.rawMimeEntityBase64
    ? base64ToBytes(req.rawMimeEntityBase64)
    : buildStructuredMimeEntityBytes({
        text: req.text,
        html: req.html,
        attachments: req.attachments,
        protectedHeaders,
      });

  const messageId = req.messageId;
  const dateHeader = new Date().toUTCString();
  const baseExtraHeaders: Record<string, string> = {
    [RELAY_LOOP_HEADER]: "1",
    "X-PGP-WKD-Status": wkdStatus,
  };
  if (wkdMethod) {
    baseExtraHeaders["X-PGP-WKD-Method"] = wkdMethod;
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
    env.SMIME_CERT_PEM &&
    env.SMIME_PRIVATE_KEY_PEM
  ) {
    const smimeCerts = parsePemCertificates(env.SMIME_CERT_PEM);
    const signerPkcs8 = parsePkcs8PrivateKeyPem(env.SMIME_PRIVATE_KEY_PEM);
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

    await dispatchViaResend(
      {
        mailFrom: fromAddress,
        rcptTo: toAddress,
        rawMimeBytes: finalRawBytes,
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

  await dispatchViaResend(
    {
      mailFrom: fromAddress,
      rcptTo: toAddress,
      rawMimeBytes: finalRawBytes,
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

    const originalSubject = message.headers.get("subject") || "(no subject)";
    const protectSubject = env.PROTECT_SUBJECT === "true";
    const protectedInnerHeaders = protectSubject
      ? [
          `Subject: ${sanitizeHeaderValue(originalSubject)}`,
          `From: ${sanitizeHeaderValue(env.RELAY_FROM)}`,
          `To: ${sanitizeHeaderValue(outboundTrigger.targetTo)}`,
        ]
      : [];

    const sourceEntityBytes =
      outboundTrigger.cleanedEntityBytes ?? baseInnerEntity;
    const sourceSplit = splitRawEmailBytes(sourceEntityBytes);
    const innerEntityBytes =
      protectedInnerHeaders.length > 0 && sourceSplit.separator
        ? buildInnerMimeEntityBytes(
            sourceSplit.headerBytes,
            sourceSplit.bodyBytes,
            protectedInnerHeaders,
          )
        : sourceEntityBytes;

    // Restore exact external In-Reply-To & preserve full References chain (including Apple Mail's Message-ID)
    // so both Apple Mail and the external recipient stay in ONE single thread.
    const outboundThread = buildOutboundThreadHeaders({
      incomingMessageId: message.headers.get("message-id"),
      incomingInReplyTo: message.headers.get("in-reply-to"),
      incomingReferences: message.headers.get("references"),
      relayDomain: env.RELAY_DOMAIN,
      storedReply: outboundTrigger.storedReply,
    });

    try {
      await processOutboundEmail(
        {
          from: env.RELAY_FROM,
          to: outboundTrigger.targetToList,
          cc: outboundTrigger.targetCcList.length > 0 ? outboundTrigger.targetCcList : undefined,
          subject: originalSubject,
          protocol: outboundTrigger.protocolOverride ?? outboundTrigger.storedReply?.preferredProtocol,
          rawMimeEntityBase64: bytesToBase64(innerEntityBytes),
          inReplyTo: outboundThread.inReplyTo,
          references: outboundThread.references,
          replyTo: env.RELAY_FROM,
        },
        env,
        deps,
      );
    } catch (err) {
      if (err instanceof OutboundKeyNotFoundError) {
        message.setReject(err.message);
        return;
      }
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
  const replyStyle = env.REPLY_ADDRESS_STYLE || "auto";
  const useShortToken =
    Boolean(env.PGP_ROUTING_KV) &&
    (replyStyle === "auto" || replyStyle === "short_token");

  let autoReplyAddr: string;
  if (useShortToken) {
    const shortToken = await computeShortReplyToken(senderForWkd, env.RELAY_DOMAIN);
    autoReplyAddr = encodeShortReplyAddress(shortToken, env.RELAY_DOMAIN);
    await saveReplyTokenRecord(
      env.PGP_ROUTING_KV,
      shortToken,
      {
        targetTo: senderForWkd,
        senderDisplayName: originalFromHeader,
        originalMessageId: inboundThread.originalMessageId,
        originalReferences: inboundThread.references,
        subject: originalSubject,
        updatedAt: new Date().toISOString(),
      },
      Number(env.REPLY_TOKEN_TTL_SECONDS) || 7776000,
    );
  } else {
    autoReplyAddr = encodeOutboundReplyAddress(senderForWkd, env.RELAY_DOMAIN);
  }

  const rewrittenFromHeader = route.rewriteReplyAddress
    ? buildRewrittenSenderHeader(originalFromHeader, autoReplyAddr, "(PGP)")
    : buildRelayFromHeader(originalFromHeader, env.RELAY_FROM);
  const rewrittenReplyToHeader = route.rewriteReplyAddress
    ? buildRewrittenSenderHeader(originalFromHeader, autoReplyAddr)
    : message.headers.get("reply-to") || originalFromHeader;
  const envelopeFromForResend = route.rewriteReplyAddress
    ? autoReplyAddr
    : env.RELAY_FROM;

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
      messageIdHeader: generateMessageId(env.RELAY_DOMAIN),
      inReplyTo: inboundThread.inReplyTo,
      references: inboundThread.references,
      extraHeaders,
      armoredCiphertext,
    });

    await dispatchViaResend(
      {
        mailFrom: envelopeFromForResend,
        rcptTo: route.destination,
        rawMimeBytes: outerRawBytes,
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
    const smimeCerts = env.SMIME_CERT_PEM
      ? parsePemCertificates(env.SMIME_CERT_PEM)
      : [];
    const smimePkcs8 = env.SMIME_PRIVATE_KEY_PEM
      ? parsePkcs8PrivateKeyPem(env.SMIME_PRIVATE_KEY_PEM)
      : undefined;
    const trustedCaCerts = env.SMIME_TRUSTED_CA_PEM
      ? parsePemCertificates(env.SMIME_TRUSTED_CA_PEM)
      : undefined;

    inboundResult = await decryptAndVerifyInboundSmime({
      contentType,
      contentTransferEncoding: message.headers.get("content-transfer-encoding") || undefined,
      bodyBytes,
      senderEmail: senderForWkd,
      recipientCert: smimeCerts[0],
      recipientPrivateKeyPkcs8: smimePkcs8,
      trustedCaCerts,
      kv: env.PGP_ROUTING_KV,
    });

    // Record preferredProtocol="smime" in KV reply token so hitting Reply in Apple Mail auto-replies in S/MIME
    if (useShortToken && env.PGP_ROUTING_KV) {
      const shortToken = await computeShortReplyToken(senderForWkd, env.RELAY_DOMAIN);
      await saveReplyTokenRecord(
        env.PGP_ROUTING_KV,
        shortToken,
        {
          targetTo: senderForWkd,
          senderDisplayName: originalFromHeader,
          preferredProtocol: "smime",
          originalMessageId: inboundThread.originalMessageId,
          originalReferences: inboundThread.references,
          subject: inboundResult.restoredSubject || originalSubject,
          updatedAt: new Date().toISOString(),
        },
        Number(env.REPLY_TOKEN_TTL_SECONDS) || 7776000,
      );
    }
  } else {
    const privateKeyArmored = route.privateKeyArmored || env.PGP_PRIVATE_KEY;
    if (!privateKeyArmored) {
      throw new Error("decrypt_to_plaintext mode requires PGP_PRIVATE_KEY");
    }
    const privateKey = await loadPrivateKey(
      privateKeyArmored,
      route.privateKeyPassphrase ?? env.PGP_PRIVATE_KEY_PASSPHRASE,
    );

    inboundResult = await decryptAndVerifyInboundEmail({
      contentType,
      bodyBytes,
      senderEmail: senderForWkd,
      privateKey,
      verifySender: route.verifySender !== false,
      wkdOptions,
    });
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
  };
  if (inboundResult.verification.fingerprint) {
    extraHeaders["X-PGP-Signer-Fingerprint"] =
      inboundResult.verification.fingerprint;
  }
  if (inboundResult.verification.wkdMethod) {
    extraHeaders["X-PGP-WKD-Method"] = inboundResult.verification.wkdMethod;
  }

  let plaintextEmailBytes: Uint8Array;
  if (route.inboundMode === "reencrypt_smime" && env.SMIME_CERT_PEM) {
    const userSmimeCert = parsePemCertificates(env.SMIME_CERT_PEM)[0];
    const reencryptedDer = await encryptSmimeEnveloped({
      payloadBytes: plaintextEntityBytes,
      recipientCert: userSmimeCert,
      cipher: "AES-CBC",
    });
    extraHeaders["X-PGP-Relay-Action"] = `${inboundResult.mode}_reencrypted_smime`;
    plaintextEmailBytes = buildSmimeEnvelopedEmailBytes({
      fromHeader: rewrittenFromHeader,
      toHeader: route.destination,
      replyToHeader: rewrittenReplyToHeader,
      subjectHeader: inboundResult.restoredSubject || originalSubject,
      dateHeader: message.headers.get("date") || new Date().toUTCString(),
      messageIdHeader: generateMessageId(env.RELAY_DOMAIN),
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
      messageIdHeader: generateMessageId(env.RELAY_DOMAIN),
      inReplyTo: inboundThread.inReplyTo,
      references: inboundThread.references,
      extraHeaders,
      mimeEntityBytes: plaintextEntityBytes,
    });
  }

  await dispatchViaResend(
    {
      mailFrom: envelopeFromForResend,
      rcptTo: route.destination,
      rawMimeBytes: plaintextEmailBytes,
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

    // 2. Health check
    if (url.pathname === "/health" && request.method === "GET") {
      return Response.json({
        ok: true,
        service: "pgp-email-router",
        relayDomain: env.RELAY_DOMAIN,
        inboundMode: env.INBOUND_MODE || "decrypt_to_plaintext",
        outboundTransport: "resend-smtps",
        injectBanner: (env.INJECT_VERIFICATION_BANNER ?? "true") !== "false",
        rewriteReplyAddress: (env.REWRITE_REPLY_ADDRESS ?? "true") !== "false",
      });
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
      if (!timingSafeEqualString(authHeader, expected)) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }

      let body: OutboundSendRequest;
      try {
        body = (await request.json()) as OutboundSendRequest;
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
      if (!timingSafeEqualString(authHeader, expected)) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
      if (!env.PGP_ROUTING_KV) {
        return Response.json(
          { error: "PGP_ROUTING_KV namespace is not bound" },
          { status: 503 },
        );
      }

      const subPath = decodeURIComponent(
        url.pathname.slice("/admin/kv".length).replace(/^\//, ""),
      );

      // GET /admin/kv?prefix=reply: -> list active keys
      if (request.method === "GET" && !subPath) {
        const prefix = url.searchParams.get("prefix") || undefined;
        const listed = await env.PGP_ROUTING_KV.list({ prefix, limit: 100 });
        return Response.json({
          ok: true,
          prefix: prefix ?? "",
          count: listed.keys.length,
          keys: listed.keys.map((k) => ({
            name: k.name,
            expiration: k.expiration ?? null,
          })),
        });
      }

      // GET /admin/kv/<key> -> inspect specific entry
      if (request.method === "GET" && subPath) {
        if (subPath.startsWith("reply:") || subPath.startsWith("route:")) {
          const val = await env.PGP_ROUTING_KV.get(subPath, "json");
          if (!val) return Response.json({ error: "Not found" }, { status: 404 });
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

      // DELETE /admin/kv/<key> -> remove mapping or pinned key
      if (request.method === "DELETE" && subPath) {
        await env.PGP_ROUTING_KV.delete(subPath);
        return Response.json({ ok: true, deleted: subPath });
      }

      return Response.json({ error: "Method Not Allowed" }, { status: 405 });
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
} satisfies ExportedHandler<Env>;
