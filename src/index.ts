import * as openpgp from "openpgp";
import {
  base64ToBytes,
  buildInnerMimeEntityBytes,
  buildMultipartEncryptedEmailBytes,
  buildMultipartSignedEntityBytes,
  buildRelayFromHeader,
  buildStructuredMimeEntityBytes,
  bytesToBase64,
  detectEncryptedKind,
  generateMessageId,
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
import type {
  Env,
  InboundMode,
  OutboundSendRequest,
  RecipientRouteConfig,
} from "./types.js";
import {
  discoverPublicKeyViaWkd,
  handleWkdServerRequest,
  parseEmailAddress,
} from "./wkd.js";

const DEFAULT_MAX_RAW_BYTES = 18 * 1024 * 1024;
const RELAY_LOOP_HEADER = "X-PGP-Relay";

export interface RuntimeDeps {
  fetchImpl?: typeof fetch;
  sendRawImpl?: (params: SmtpSendParams, env: Env) => Promise<{ smtpReply: string }>;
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

/**
 * Constant-time string comparison for Bearer token verification.
 */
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
 *   1. Subaddress syntax: `out+<local>=<domain>@<RELAY_DOMAIN>` (works from any mail client)
 *   2. Explicit header:   `outbound@<RELAY_DOMAIN>` + `X-PGP-Target-To: <recipient>`
 *
 * Returns `{ targetTo, authorized }` when the message targets an outbound relay address,
 * or `null` if it is a normal inbound email.
 */
export function parseOutboundEmailTrigger(
  message: ForwardableEmailMessage,
  env: Env,
): { targetTo: string; authorized: boolean; reason?: string } | null {
  const parsedTo = parseEmailAddress(message.to);
  if (!parsedTo || parsedTo.domain !== env.RELAY_DOMAIN.toLowerCase()) {
    return null;
  }

  let targetTo: string | null = null;

  // Format 1: out+alice=example.com@<RELAY_DOMAIN>
  if (parsedTo.localPart.startsWith("out+")) {
    const encodedTarget = parsedTo.localPart.slice(4);
    const eqIdx = encodedTarget.lastIndexOf("=");
    if (eqIdx > 0 && eqIdx < encodedTarget.length - 1) {
      const candidate = `${encodedTarget.slice(0, eqIdx)}@${encodedTarget.slice(eqIdx + 1)}`;
      if (parseEmailAddress(candidate)) {
        targetTo = candidate;
      }
    }
  }

  // Format 2: outbound@<RELAY_DOMAIN> + X-PGP-Target-To header
  if (!targetTo && parsedTo.localPart === "outbound") {
    const headerTarget = message.headers.get("x-pgp-target-to")?.trim();
    if (headerTarget && parseEmailAddress(headerTarget)) {
      targetTo = headerTarget;
    }
  }

  if (!targetTo) {
    return null;
  }

  // Enforce sender allowlist
  const allowed = (env.ALLOWED_OUTBOUND_SENDERS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const senderNormalized =
    parseEmailAddress(message.from)?.normalized ?? message.from.toLowerCase();

  if (!allowed.includes(senderNormalized)) {
    return {
      targetTo,
      authorized: false,
      reason: `Sender ${senderNormalized} is not in ALLOWED_OUTBOUND_SENDERS`,
    };
  }

  // Enforce DMARC / SPF+DKIM anti-spoofing check unless explicitly disabled
  const requireAuth = (env.REQUIRE_OUTBOUND_AUTH ?? "true") !== "false";
  if (requireAuth && !hasPassingOutboundAuth(message.headers)) {
    return {
      targetTo,
      authorized: false,
      reason:
        "Outbound relay requires passing DMARC (or SPF+DKIM) Authentication-Results",
    };
  }

  return { targetTo, authorized: true };
}

/**
 * Resolves inbound recipient configuration:
 *   1. Exact match in KV (`route:<to>`)
 *   2. Base address without `+subaddress` in KV (`route:<base>@<domain>`)
 *   3. Dynamic mapping to `<local>@<INBOUND_TARGET_DOMAIN>` (if configured)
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
      : "decrypt_to_plaintext";

  if (env.PGP_ROUTING_KV) {
    const exact = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
      `route:${normalized}`,
      "json",
    );
    if (exact) {
      return {
        inboundMode: defaultMode,
        publicKeyArmored: env.PGP_PUBLIC_KEY,
        privateKeyArmored: env.PGP_PRIVATE_KEY,
        privateKeyPassphrase: env.PGP_PRIVATE_KEY_PASSPHRASE,
        protectSubject: env.PROTECT_SUBJECT === "true",
        verifySender: true,
        ...exact,
      };
    }

    if (parsed && parsed.localPart.includes("+")) {
      const baseLocal = parsed.localPart.split("+")[0];
      const baseRoute = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
        `route:${baseLocal}@${parsed.domain}`,
        "json",
      );
      if (baseRoute) {
        return {
          inboundMode: defaultMode,
          publicKeyArmored: env.PGP_PUBLIC_KEY,
          privateKeyArmored: env.PGP_PRIVATE_KEY,
          privateKeyPassphrase: env.PGP_PRIVATE_KEY_PASSPHRASE,
          protectSubject: env.PROTECT_SUBJECT === "true",
          verifySender: true,
          ...baseRoute,
        };
      }
    }
  }

  // Dynamic recipient mapping on user's domain (e.g. me@cf-bounce.example.com -> me@example.com)
  let destination = env.DEFAULT_DESTINATION;
  if (parsed && env.INBOUND_TARGET_DOMAIN && parsed.localPart !== "pgp-relay") {
    destination = `${parsed.localPart}@${env.INBOUND_TARGET_DOMAIN.toLowerCase()}`;
  }

  if (!destination) {
    return null;
  }

  return {
    destination,
    inboundMode: defaultMode,
    publicKeyArmored: env.PGP_PUBLIC_KEY,
    privateKeyArmored: env.PGP_PRIVATE_KEY,
    privateKeyPassphrase: env.PGP_PRIVATE_KEY_PASSPHRASE,
    protectSubject: env.PROTECT_SUBJECT === "true",
    verifySender: true,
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
 * Discovers recipient public key via WKD (or override), signs with PGP_PRIVATE_KEY,
 * encrypts to recipient's key (or falls back to RFC 3156 multipart/signed when allowed),
 * and sends raw RFC 5322 MIME via Resend SMTPS.
 */
export async function processOutboundEmail(
  req: OutboundSendRequest,
  env: Env,
  deps?: RuntimeDeps,
): Promise<{
  mode: "encrypted_and_signed" | "encrypted_only" | "signed_only" | "plaintext";
  wkdStatus: string;
  wkdMethod?: string;
  messageId: string;
}> {
  const fromAddress = sanitizeHeaderValue(req.from || env.RELAY_FROM);
  const toAddress = sanitizeHeaderValue(req.to);
  const subject = sanitizeHeaderValue(req.subject || "(no subject)");
  const shouldSign = req.sign ?? Boolean(env.PGP_PRIVATE_KEY);
  const shouldEncrypt = req.encrypt ?? true;
  const requireEncryption =
    req.requireEncryption ?? env.OUTBOUND_REQUIRE_ENCRYPTION === "true";
  const protectSubject = req.protectSubject ?? env.PROTECT_SUBJECT === "true";

  // 1. Discover recipient's public key via WKD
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

  const messageId = generateMessageId(env.RELAY_DOMAIN);
  const dateHeader = new Date().toUTCString();
  const baseExtraHeaders: Record<string, string> = {
    [RELAY_LOOP_HEADER]: "1",
    "X-PGP-WKD-Status": wkdStatus,
  };
  if (wkdMethod) {
    baseExtraHeaders["X-PGP-WKD-Method"] = wkdMethod;
  }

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
      toHeader: toAddress,
      replyToHeader: req.replyTo,
      subjectHeader: protectSubject ? "..." : subject,
      dateHeader,
      messageIdHeader: messageId,
      inReplyTo: req.inReplyTo,
      references: req.references,
      extraHeaders: baseExtraHeaders,
      armoredCiphertext,
    });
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
      toHeader: toAddress,
      replyToHeader: req.replyTo,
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
      toHeader: toAddress,
      replyToHeader: req.replyTo,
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

  return { mode, wkdStatus, wkdMethod, messageId };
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

  // 4. DIRECTION A: Outbound (Plaintext email -> Worker -> Sign + WKD Encrypt -> Resend -> Arbitrary Recipient)
  const outboundTrigger = parseOutboundEmailTrigger(message, env);
  if (outboundTrigger) {
    if (!outboundTrigger.authorized) {
      message.setReject(outboundTrigger.reason || "Unauthorized outbound relay sender");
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

    const innerEntityBytes = buildInnerMimeEntityBytes(
      headerBytes,
      bodyBytes,
      protectedInnerHeaders,
    );

    try {
      await processOutboundEmail(
        {
          from: env.RELAY_FROM,
          to: outboundTrigger.targetTo,
          subject: originalSubject,
          rawMimeEntityBase64: bytesToBase64(innerEntityBytes),
          inReplyTo: message.headers.get("in-reply-to") ?? undefined,
          references: message.headers.get("references") ?? undefined,
          replyTo: message.headers.get("reply-to") ?? env.RELAY_FROM,
        },
        env,
        deps,
      );
    } catch (err) {
      if (err instanceof OutboundKeyNotFoundError) {
        message.setReject(err.message);
        return;
      }
      // Transient error -> throw so Cloudflare returns 4xx SMTP retry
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
  const wkdOptions = {
    kv: env.PGP_ROUTING_KV,
    cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
    fetchImpl: deps?.fetchImpl,
  };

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

    const alreadyEncrypted = detectEncryptedKind(contentType, bodyBytes);
    if (alreadyEncrypted) {
      // Pass through already-encrypted mail untouched via Cloudflare Email Routing forward()
      const passHeaders = new Headers();
      passHeaders.set("X-PGP-Relay-Action", `retain-passthrough-${alreadyEncrypted}`);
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
    };
    if (verifyResult.fingerprint) {
      extraHeaders["X-PGP-Signer-Fingerprint"] = verifyResult.fingerprint;
    }

    const outerRawBytes = buildMultipartEncryptedEmailBytes({
      fromHeader: buildRelayFromHeader(originalFromHeader, env.RELAY_FROM),
      toHeader: route.destination,
      replyToHeader: message.headers.get("reply-to") || originalFromHeader,
      subjectHeader: protectSubject ? "..." : originalSubject,
      dateHeader: message.headers.get("date") || new Date().toUTCString(),
      messageIdHeader: generateMessageId(env.RELAY_DOMAIN),
      inReplyTo: message.headers.get("in-reply-to"),
      references: message.headers.get("references"),
      extraHeaders,
      armoredCiphertext,
    });

    await dispatchViaResend(
      {
        mailFrom: env.RELAY_FROM,
        rcptTo: route.destination,
        rawMimeBytes: outerRawBytes,
      },
      env,
      deps,
    );
    return;
  }

  // Mode 2: DECRYPT & VERIFY TO PLAINTEXT (default)
  const privateKeyArmored = route.privateKeyArmored || env.PGP_PRIVATE_KEY;
  if (!privateKeyArmored) {
    throw new Error("decrypt_to_plaintext mode requires PGP_PRIVATE_KEY");
  }
  const privateKey = await loadPrivateKey(
    privateKeyArmored,
    route.privateKeyPassphrase ?? env.PGP_PRIVATE_KEY_PASSPHRASE,
  );

  const inboundResult = await decryptAndVerifyInboundEmail({
    contentType,
    bodyBytes,
    senderEmail: senderForWkd,
    privateKey,
    verifySender: route.verifySender !== false,
    wkdOptions,
  });

  if (!inboundResult.decrypted) {
    // Already plaintext (signed or unsigned) -> forward directly via Email Routing with verification headers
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
    if (inboundResult.verification.wkdMethod) {
      forwardHeaders.set(
        "X-PGP-WKD-Method",
        inboundResult.verification.wkdMethod,
      );
    }
    await message.forward(route.destination, forwardHeaders);
    return;
  }

  // Decrypted PGP/MIME or Inline PGP -> wrap binary-safe plaintext MIME entity & forward via Resend
  const extraHeaders: Record<string, string> = {
    [RELAY_LOOP_HEADER]: "1",
    "X-PGP-Relay-Action": inboundResult.mode,
    "X-PGP-Decrypted": "true",
    "X-PGP-Signature-Status": inboundResult.verification.status,
    "X-Original-From": message.from,
    "X-Original-To": message.to,
  };
  if (inboundResult.verification.fingerprint) {
    extraHeaders["X-PGP-Signer-Fingerprint"] =
      inboundResult.verification.fingerprint;
  }
  if (inboundResult.verification.wkdMethod) {
    extraHeaders["X-PGP-WKD-Method"] = inboundResult.verification.wkdMethod;
  }

  const plaintextEmailBytes = wrapEntityWithRfc5322Headers({
    fromHeader: buildRelayFromHeader(originalFromHeader, env.RELAY_FROM),
    toHeader: route.destination,
    replyToHeader: message.headers.get("reply-to") || originalFromHeader,
    subjectHeader: inboundResult.restoredSubject || originalSubject,
    dateHeader: message.headers.get("date") || new Date().toUTCString(),
    messageIdHeader: generateMessageId(env.RELAY_DOMAIN),
    inReplyTo: message.headers.get("in-reply-to"),
    references: message.headers.get("references"),
    extraHeaders,
    mimeEntityBytes: inboundResult.plaintextEntityBytes!,
  });

  await dispatchViaResend(
    {
      mailFrom: env.RELAY_FROM,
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

      if (!body.to || !parseEmailAddress(body.to)) {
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
