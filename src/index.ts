import { EmailMessage } from "cloudflare:email";
import * as openpgp from "openpgp";
import {
  base64ToBytes,
  buildInnerMimeEntityBytes,
  buildMultipartEncryptedEmailBytes,
  buildMultipartSignedEntityBytes,
  buildRelayFromHeader,
  buildStructuredMimeEntityBytes,
  bytesToReadableStream,
  detectAlreadyEncrypted,
  generateMessageId,
  sanitizeHeaderValue,
  splitRawEmailBytes,
  streamToBytes,
  wrapEntityWithRfc5322Headers,
} from "./mime.js";
import {
  encryptBinaryPayload,
  loadPrivateKey,
  signBinaryPayloadDetached,
  verifyInboundSignature,
} from "./pgp.js";
import type {
  Env,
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
 * Resolves inbound recipient configuration from KV (exact address or +subaddress stripped)
 * or falls back to default env vars + PGP_PUBLIC_KEY.
 */
async function resolveInboundRoute(
  recipientAddress: string,
  env: Env,
): Promise<RecipientRouteConfig | null> {
  const parsed = parseEmailAddress(recipientAddress);
  const normalized = parsed?.normalized ?? recipientAddress.toLowerCase();

  if (env.PGP_ROUTING_KV) {
    const exact = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
      `route:${normalized}`,
      "json",
    );
    if (exact) return exact;

    // Try stripping +subaddress (e.g. me+bank@domain -> me@domain)
    if (parsed && parsed.localPart.includes("+")) {
      const baseLocal = parsed.localPart.split("+")[0];
      const baseRoute = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
        `route:${baseLocal}@${parsed.domain}`,
        "json",
      );
      if (baseRoute) return baseRoute;
    }
  }

  if (env.DEFAULT_DESTINATION && env.PGP_PUBLIC_KEY) {
    return {
      destination: env.DEFAULT_DESTINATION,
      publicKeyArmored: env.PGP_PUBLIC_KEY,
      protectSubject: env.PROTECT_SUBJECT === "true",
      passThroughEncrypted: true,
      verifySender: true,
    };
  }

  return null;
}

/**
 * Core outbound pipeline: discovers recipient public key via WKD (or uses override),
 * optionally signs with PGP_PRIVATE_KEY, encrypts if a key is available (or fails closed
 * when requireEncryption is true), and dispatches via env.EMAIL.send().
 */
export async function processOutboundEmail(
  req: OutboundSendRequest,
  env: Env,
  fetchImpl?: typeof fetch,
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

  // 1. Discover recipient's public key if encryption is requested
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
        fetchImpl,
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

  // 2. Load private signing key if signing is requested
  let signingKey: openpgp.PrivateKey | undefined;
  if (shouldSign) {
    if (!env.PGP_PRIVATE_KEY) {
      throw new Error("Signing requested but PGP_PRIVATE_KEY secret is not configured");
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
  let mode: "encrypted_and_signed" | "encrypted_only" | "signed_only" | "plaintext";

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

  const outboundMsg = new EmailMessage(
    fromAddress,
    toAddress,
    bytesToReadableStream(finalRawBytes),
  );
  await env.EMAIL.send(outboundMsg);

  return { mode, wkdStatus, wkdMethod, messageId };
}

export class OutboundKeyNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OutboundKeyNotFoundError";
  }
}

/**
 * Checks whether an incoming email to `outbound@<RELAY_DOMAIN>` is authorized
 * to trigger email-based outbound PGP relay (requires sender in ALLOWED_OUTBOUND_SENDERS
 * and an X-PGP-Target-To header).
 */
function isAuthorizedOutboundTrigger(
  message: ForwardableEmailMessage,
  env: Env,
): string | null {
  const targetTo = message.headers.get("x-pgp-target-to")?.trim();
  if (!targetTo) return null;

  const parsedTo = parseEmailAddress(message.to);
  if (
    !parsedTo ||
    parsedTo.localPart !== "outbound" ||
    parsedTo.domain !== env.RELAY_DOMAIN.toLowerCase()
  ) {
    return null;
  }

  const allowed = (env.ALLOWED_OUTBOUND_SENDERS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const senderNormalized =
    parseEmailAddress(message.from)?.normalized ?? message.from.toLowerCase();

  if (!allowed.includes(senderNormalized)) {
    return null;
  }

  return targetTo;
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
      });
    }

    // 3. Authenticated Outbound PGP Relay API: POST /send
    if (url.pathname === "/send" && request.method === "POST") {
      if (!env.OUTBOUND_API_TOKEN) {
        return Response.json(
          { error: "Outbound API is disabled (OUTBOUND_API_TOKEN not set)" },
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
          { error: "Provide at least one of 'text', 'html', or 'rawMimeEntityBase64'" },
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
    _ctx: ExecutionContext,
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

    // 4. Optional email-triggered outbound path (authorized sender -> outbound@<RELAY_DOMAIN> + X-PGP-Target-To)
    const outboundTarget = isAuthorizedOutboundTrigger(message, env);
    if (outboundTarget) {
      const innerEntityBytes = buildInnerMimeEntityBytes(headerBytes, bodyBytes);
      // Convert innerEntityBytes to base64 chunk-safely for processOutboundEmail
      let binaryStr = "";
      const chunkSize = 0x8000;
      for (let i = 0; i < innerEntityBytes.byteLength; i += chunkSize) {
        binaryStr += String.fromCharCode(
          ...innerEntityBytes.subarray(i, i + chunkSize),
        );
      }
      await processOutboundEmail(
        {
          from: env.RELAY_FROM,
          to: outboundTarget,
          subject: message.headers.get("subject") || "(no subject)",
          rawMimeEntityBase64: btoa(binaryStr),
          inReplyTo: message.headers.get("in-reply-to") ?? undefined,
          references: message.headers.get("references") ?? undefined,
          replyTo: message.headers.get("reply-to") ?? message.from,
        },
        env,
      );
      return;
    }

    // 5. Resolve inbound recipient route
    const route = await resolveInboundRoute(message.to, env);
    if (!route) {
      message.setReject(`No PGP routing configuration for recipient ${message.to}`);
      return;
    }

    const contentType = message.headers.get("content-type") || "";
    const originalFromHeader = message.headers.get("from") || message.from;
    const senderForWkd =
      parseEmailAddress(originalFromHeader)?.normalized ?? message.from;

    // 6. Verify incoming PGP signature via WKD (multipart/signed or inline cleartext)
    const verifyResult =
      route.verifySender === false
        ? { status: "unsigned" as const }
        : await verifyInboundSignature({
            contentType,
            bodyBytes,
            senderEmail: senderForWkd,
            wkdOptions: {
              kv: env.PGP_ROUTING_KV,
              cacheTtlSeconds: Number(env.WKD_CACHE_TTL_SECONDS) || 3600,
            },
          });

    // 7. Pass-through if already PGP-encrypted (preserves original PGP + DKIM signatures)
    const alreadyEncrypted = detectAlreadyEncrypted(contentType, bodyBytes);
    if (alreadyEncrypted && route.passThroughEncrypted !== false) {
      const passThroughHeaders = new Headers();
      passThroughHeaders.set(
        "X-PGP-Relay-Action",
        `passthrough-${alreadyEncrypted}`,
      );
      passThroughHeaders.set("X-PGP-Signature-Status", verifyResult.status);
      if (verifyResult.fingerprint) {
        passThroughHeaders.set(
          "X-PGP-Signer-Fingerprint",
          verifyResult.fingerprint,
        );
      }
      await message.forward(route.destination, passThroughHeaders);
      return;
    }

    // 8. Encrypt plaintext/unencrypted inbound email (binary-safe Uint8Array)
    const originalSubject = message.headers.get("subject") || "(no subject)";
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

    // Fail-closed: if key parsing or encryption throws, Cloudflare returns a 4xx temporary SMTP error
    const recipientPublicKey = await openpgp.readKey({
      armoredKey: route.publicKeyArmored,
    });

    const armoredCiphertext = await encryptBinaryPayload({
      payloadBytes: innerEntityBytes,
      recipientPublicKey,
    });

    const extraHeaders: Record<string, string> = {
      [RELAY_LOOP_HEADER]: "1",
      "X-PGP-Relay-Action": "encrypted-inbound",
      "X-PGP-Signature-Status": verifyResult.status,
      "X-Original-From": message.from,
      "X-Original-To": message.to,
    };
    if (verifyResult.fingerprint) {
      extraHeaders["X-PGP-Signer-Fingerprint"] = verifyResult.fingerprint;
    }
    if (verifyResult.wkdMethod) {
      extraHeaders["X-PGP-WKD-Method"] = verifyResult.wkdMethod;
    }

    const outerRawBytes = buildMultipartEncryptedEmailBytes({
      fromHeader: buildRelayFromHeader(originalFromHeader, env.RELAY_FROM),
      toHeader: message.headers.get("to") || message.to,
      replyToHeader: message.headers.get("reply-to") || originalFromHeader,
      subjectHeader: protectSubject ? "..." : originalSubject,
      dateHeader:
        message.headers.get("date") || new Date().toUTCString(),
      messageIdHeader: generateMessageId(env.RELAY_DOMAIN),
      inReplyTo: message.headers.get("in-reply-to"),
      references: message.headers.get("references"),
      extraHeaders,
      armoredCiphertext,
    });

    const outbound = new EmailMessage(
      env.RELAY_FROM,
      route.destination,
      bytesToReadableStream(outerRawBytes),
    );
    await env.EMAIL.send(outbound);
  },
} satisfies ExportedHandler<Env>;
