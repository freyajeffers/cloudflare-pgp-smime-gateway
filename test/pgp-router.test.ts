import { env, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import * as asn1js from "asn1js";
import * as openpgp from "openpgp";
import * as pkijs from "pkijs";
import { beforeAll, describe, expect, it, vi } from "vitest";
import worker, {
  getRelayDomainConfig,
  handleEmailEvent,
  hasPassingOutboundAuth,
  OutboundKeyNotFoundError,
  processOutboundEmail,
  resolveCorrespondentPolicy,
  verifySvixSignature,
  type RuntimeDeps,
} from "../src/index.js";
import {
  buildMultipartEncryptedEmailBytes,
  buildMultipartSignedEntityBytes,
  bytesToBase64,
  bytesToReadableStream,
  concatBytes,
  decodeQuotedPrintableBytes,
  decodeRfc2047,
  encodeOutboundReplyAddress,
  encodeQuotedPrintable,
  encodeRfc2047Header,
  extractAndStripComposeDirectives,
  extractAttachedPgpKeysFromMime,
  extractMultipartEncryptedPayload,
  extractMultipartSignedParts,
  getHeaderValue,
  indexOfBytes,
  injectProtectedHeadersIntoMimeEntity,
  injectVerificationBannerBytes,
  splitRawEmailBytes,
  stripEchoedVerificationBanner,
} from "../src/mime.js";
import {
  encryptBinaryPayload,
  signBinaryPayloadDetached,
} from "../src/pgp.js";
import {
  dotStuffMimeBytes,
  injectIdempotencyHeader,
  sendRawEmailViaResendSmtp,
  unstuffSmtpData,
  type SmtpSendParams,
} from "../src/resend.js";
import type { Env } from "../src/types.js";
import {
  buildAutocryptGossipHeader,
  buildWkdUrls,
  computeDaneOpenPgpKeyName,
  computeWkdHash,
  discoverPublicKeyViaWkd,
  parseAutocryptHeader,
} from "../src/wkd.js";
import { computeShortReplyToken } from "../src/threading.js";
import {
  buildSmimeEnvelopedEmailBytes,
  buildSmimeMultipartSignedEntityBytes,
  certSupportsEncryption,
  certToPem,
  computeDaneSmimeaName,
  decryptAndVerifyInboundSmime,
  discoverSmimeCertificate,
  encryptSmimeEnveloped,
  signSmimeDetached,
} from "../src/smime.js";

const encoder = new TextEncoder();

interface KeyPairFixture {
  privateKeyArmored: string;
  publicKeyArmored: string;
  privateKey: openpgp.PrivateKey;
  publicKey: openpgp.Key;
  fingerprint: string;
}

async function generateFixtureKeyPair(
  name: string,
  email: string,
): Promise<KeyPairFixture> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "ecc",
    curve: "curve25519Legacy",
    userIDs: [{ name, email }],
    format: "armored",
  });
  const privObj = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const pubObj = await openpgp.readKey({ armoredKey: publicKey });
  return {
    privateKeyArmored: privateKey,
    publicKeyArmored: publicKey,
    privateKey: privObj,
    publicKey: pubObj,
    fingerprint: pubObj.getFingerprint().toUpperCase(),
  };
}

function createMockForwardableMessage(params: {
  from: string;
  to: string;
  headers: Record<string, string>;
  rawBytes: Uint8Array;
}) {
  const forwarded: Array<{ rcptTo: string; headers?: Headers }> = [];
  const rejected: string[] = [];
  const headerObj = new Headers(params.headers);

  const message = {
    from: params.from,
    to: params.to,
    headers: headerObj,
    raw: bytesToReadableStream(params.rawBytes),
    rawSize: params.rawBytes.byteLength,
    canBeForwarded: true,
    setReject(reason: string) {
      rejected.push(reason);
    },
    async forward(rcptTo: string, headers?: Headers) {
      forwarded.push({ rcptTo, headers });
      return { messageId: "mock-forwarded-id" };
    },
    async reply() {
      return { messageId: "mock-reply-id" };
    },
  } as unknown as ForwardableEmailMessage;

  return { message, forwarded, rejected };
}

function createMockResendTransport() {
  const sent: SmtpSendParams[] = [];
  const sendRawImpl: NonNullable<RuntimeDeps["sendRawImpl"]> = async (params) => {
    sent.push(params);
    return { smtpReply: `250 OK id=mock-resend-${sent.length}` };
  };
  return { sent, sendRawImpl };
}

function extractArmoredPgpBlock(rawBytes: Uint8Array): string {
  const text = new TextDecoder("latin1").decode(rawBytes);
  const start = text.indexOf("-----BEGIN PGP MESSAGE-----");
  const end = text.indexOf("-----END PGP MESSAGE-----");
  if (start === -1 || end === -1) {
    throw new Error("No PGP MESSAGE block found in email");
  }
  return text.slice(start, end + "-----END PGP MESSAGE-----".length);
}

describe("Cloudflare Workers Bidirectional PGP Gateway (pgp.example.com)", () => {
  let ownerKeys: KeyPairFixture;
  let aliceKeys: KeyPairFixture;

  beforeAll(async () => {
    ownerKeys = await generateFixtureKeyPair(
      "Gateway Owner",
      "me@pgp.example.com",
    );
    aliceKeys = await generateFixtureKeyPair(
      "Alice External",
      "alice@external.example",
    );
  });

  function makeBaseEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...(env as unknown as Env),
      RESEND_API_KEY: "re_test_mock_key",
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      PGP_PRIVATE_KEY: ownerKeys.privateKeyArmored,
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      INBOUND_TARGET_DOMAIN: "example.com",
      DEFAULT_DESTINATION: "me@example.com",
      INBOUND_MODE: "decrypt_to_plaintext",
      INJECT_VERIFICATION_BANNER: "true",
      REWRITE_REPLY_ADDRESS: "true",
      REQUIRE_OUTBOUND_AUTH: "true",
      ALLOWED_OUTBOUND_SENDERS: "me@example.com,owner@family.example",
      ...overrides,
    };
  }

  it("computes the exact RFC / draft-koch WKD Z-Base-32 hash and URLs", async () => {
    const hash = await computeWkdHash("Joe.Doe");
    expect(hash).toBe("iy9q119eutrkn8s1mk4r39qejnbu3n5q");

    const urls = await buildWkdUrls("Joe.Doe@Example.COM");
    expect(urls).not.toBeNull();
    expect(urls!.advancedUrl).toBe(
      "https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=joe.doe",
    );
    expect(urls!.directUrl).toBe(
      "https://example.com/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=joe.doe",
    );
  });

  it("executes full Resend SMTPS handshake with AUTH PLAIN and binary-safe RFC 5321 dot-stuffing", async () => {
    const rawWithLeadingDotAndBinary = concatBytes(
      encoder.encode(
        "From: me@pgp.example.com\r\nTo: alice@external.example\r\n\r\n.leading-dot-line\r\n",
      ),
      new Uint8Array([0xff, 0xfe, 0x80, 0x00, 0x0d, 0x0a]),
    );

    const stuffed = dotStuffMimeBytes(rawWithLeadingDotAndBinary);
    expect(Array.from(unstuffSmtpData(stuffed))).toEqual(
      Array.from(rawWithLeadingDotAndBinary),
    );

    const writtenChunks: Uint8Array[] = [];
    const serverReplies = [
      "220 smtp.resend.com ESMTP\r\n",
      "250-smtp.resend.com\r\n250 AUTH PLAIN LOGIN\r\n",
      "235 2.7.0 Authentication successful\r\n",
      "250 2.1.0 Ok\r\n",
      "250 2.1.5 Ok\r\n",
      "354 End data with <CR><LF>.<CR><LF>\r\n",
      "250 2.0.0 Ok: queued as resend-123\r\n",
      "221 2.0.0 Bye\r\n",
    ];
    let replyIdx = 0;
    let controllerRef!: ReadableStreamDefaultController<Uint8Array>;

    const mockReadable = new ReadableStream<Uint8Array>({
      start(controller) {
        controllerRef = controller;
        controller.enqueue(encoder.encode(serverReplies[replyIdx++]));
      },
    });

    const mockWritable = new WritableStream<Uint8Array>({
      write(chunk) {
        writtenChunks.push(chunk);
        if (replyIdx < serverReplies.length) {
          controllerRef.enqueue(encoder.encode(serverReplies[replyIdx++]));
        }
      },
    });

    const mockConnect = vi.fn(() => ({
      readable: mockReadable,
      writable: mockWritable,
      closed: Promise.resolve(),
      opened: Promise.resolve({}),
      close: vi.fn(async () => {}),
    })) as unknown as typeof import("cloudflare:sockets").connect;

    const res = await sendRawEmailViaResendSmtp(
      {
        mailFrom: "me@pgp.example.com",
        rcptTo: "alice@external.example",
        rawMimeBytes: rawWithLeadingDotAndBinary,
      },
      {
        apiKey: "re_secret_123",
        ehloDomain: "pgp.example.com",
        connectImpl: mockConnect,
      },
    );

    expect(res.smtpReply).toContain("resend-123");
    const transcript = new TextDecoder("latin1").decode(
      concatBytes(...writtenChunks),
    );
    expect(transcript).toContain("EHLO pgp.example.com\r\n");
    expect(transcript).toContain(
      `AUTH PLAIN ${btoa("\0resend\0re_secret_123")}\r\n`,
    );
    expect(transcript).toContain("\r\n..leading-dot-line\r\n");
  });

  it("INBOUND + AUTO-REPLY LOOP: decrypts multipart/mixed, injects text+HTML WKD banners, preserves 8bit binary attachment, rewrites From/Reply-To, and routes Reply back outbound", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).includes("openpgpkey.external.example")) {
        return new Response(aliceKeys.publicKey.write(), {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const binary8BitAttachment = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0xff, 0xfe, 0x80, 0x00, 0xde, 0xad, 0xbe, 0xef,
    ]);

    const innerMultipartMixed = concatBytes(
      encoder.encode(
        [
          "Subject: Restored Secret Subject",
          'Content-Type: multipart/mixed; boundary="mix1"',
          "",
          "--mix1",
          'Content-Type: multipart/alternative; boundary="alt1"',
          "",
          "--alt1",
          'Content-Type: text/plain; charset="utf-8"',
          "Content-Transfer-Encoding: 8bit",
          "",
          "Plaintext body from Alice.",
          "--alt1",
          'Content-Type: text/html; charset="utf-8"',
          "Content-Transfer-Encoding: 8bit",
          "",
          "<html><body><p>HTML body from Alice.</p></body></html>",
          "--alt1--",
          "--mix1",
          'Content-Type: application/octet-stream; name="raw8bit.bin"',
          'Content-Disposition: attachment; filename="raw8bit.bin"',
          "Content-Transfer-Encoding: 8bit",
          "",
          "",
        ].join("\r\n"),
      ),
      binary8BitAttachment,
      encoder.encode("\r\n--mix1--\r\n"),
    );

    const armoredCiphertext = await encryptBinaryPayload({
      payloadBytes: innerMultipartMixed,
      recipientPublicKey: ownerKeys.publicKey,
      signingKey: aliceKeys.privateKey,
    });

    const incomingEncrypted = buildMultipartEncryptedEmailBytes({
      fromHeader: '"Alice External" <alice@external.example>',
      toHeader: "me@pgp.example.com",
      subjectHeader: "...",
      dateHeader: "Sun, 27 Dec 2026 10:50:00 -0800",
      messageIdHeader: "<enc-in-mix@external.example>",
      armoredCiphertext,
    });
    const incomingCt = getHeaderValue(
      splitRawEmailBytes(incomingEncrypted).headerBytes,
      "content-type",
    )!;

    const inboundMsg = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: '"Alice External" <alice@external.example>',
        to: "me@pgp.example.com",
        subject: "...",
        "content-type": incomingCt,
      },
      rawBytes: incomingEncrypted,
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(inboundMsg.message, { ...makeBaseEnv(), REPLY_ADDRESS_STYLE: "encoded_out" }, ctx, {
      fetchImpl: mockFetch,
      sendRawImpl,
    });
    await waitOnExecutionContext(ctx);

    expect(inboundMsg.rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    expect(sent[0].rcptTo).toBe("me@example.com");

    const expectedReplyAddr = encodeOutboundReplyAddress(
      "alice@external.example",
      "pgp.example.com",
    );
    expect(expectedReplyAddr).toBe(
      "out+alice=external.example@pgp.example.com",
    );

    const outSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    expect(getHeaderValue(outSplit.headerBytes, "subject")).toBe(
      "Restored Secret Subject",
    );
    expect(getHeaderValue(outSplit.headerBytes, "from")).toContain(
      expectedReplyAddr,
    );
    expect(getHeaderValue(outSplit.headerBytes, "reply-to")).toContain(
      expectedReplyAddr,
    );
    expect(getHeaderValue(outSplit.headerBytes, "to")).toBe(
      "me@example.com",
    );
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-decrypted")).toBe("true");
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-signature-status")).toBe(
      "valid",
    );

    // Verify both plaintext and HTML banners were injected cleanly
    const outText = new TextDecoder("latin1").decode(outSplit.bodyBytes);
    expect(outText).toContain("[PGP SIGNATURE VERIFIED]");
    expect(outText).toContain('data-pgp-gateway-banner="1"');
    expect(outText).toContain("Plaintext body from Alice.");
    expect(outText).toContain("<p>HTML body from Alice.</p>");

    // Verify 8bit non-UTF-8 attachment bytes survived untouched inside multipart/mixed!
    expect(indexOfBytes(outSplit.bodyBytes, binary8BitAttachment)).not.toBe(-1);

    // Step 2: Simulate hitting "Reply" in Apple Mail -> automatically goes to expectedReplyAddr!
    const replyRaw = encoder.encode(
      [
        "From: me@example.com",
        `To: ${expectedReplyAddr}`,
        "Subject: Re: Restored Secret Subject",
        "In-Reply-To: <enc-in-mix@external.example>",
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "Got your file, Alice! Replying directly from Apple Mail.",
      ].join("\r\n"),
    );

    const replyMsg = createMockForwardableMessage({
      from: "me@example.com",
      to: expectedReplyAddr,
      headers: {
        from: "me@example.com",
        to: expectedReplyAddr,
        subject: "Re: Restored Secret Subject",
        "in-reply-to": "<enc-in-mix@external.example>",
        "authentication-results": "mx.cloudflare.net; dmarc=pass; spf=pass; dkim=pass",
        "content-type": 'text/plain; charset="utf-8"',
      },
      rawBytes: replyRaw,
    });

    await handleEmailEvent(replyMsg.message, makeBaseEnv(), ctx, {
      fetchImpl: mockFetch,
      sendRawImpl,
    });

    expect(replyMsg.rejected).toHaveLength(0);
    expect(sent).toHaveLength(2);
    expect(sent[1].rcptTo).toBe("alice@external.example");
    expect(sent[1].mailFrom).toBe("me@pgp.example.com");

    // Alice decrypts Owner's reply AND verifies Owner's signature!
    const armoredReply = extractArmoredPgpBlock(sent[1].rawMimeBytes);
    const decryptedReply = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: armoredReply }),
      decryptionKeys: aliceKeys.privateKey,
      verificationKeys: ownerKeys.publicKey,
      format: "utf8",
    });
    await expect(decryptedReply.signatures[0].verified).resolves.toBe(true);
    expect(decryptedReply.data).toContain("Replying directly from Apple Mail.");
  });

  it("OUTBOUND SECURITY: rejects spoofed outbound trigger without passing DMARC/SPF+DKIM", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const { message, rejected } = createMockForwardableMessage({
      from: "me@example.com",
      to: "out+alice=external.example@pgp.example.com",
      headers: {
        from: "me@example.com",
        to: "out+alice=external.example@pgp.example.com",
        subject: "Spoofed!",
        "authentication-results": "mx.cloudflare.net; dmarc=fail; spf=fail",
      },
      rawBytes: encoder.encode("From: me@example.com\r\n\r\nSpoofed body"),
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(message, makeBaseEnv(), ctx, { sendRawImpl });
    expect(sent).toHaveLength(0);
    expect(rejected[0]).toMatch(/DMARC/i);
  });

  it("INBOUND (retain_encryption): passes already-encrypted mail untouched AND encrypts plaintext inbound mail", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const alreadyEnc = buildMultipartEncryptedEmailBytes({
      fromHeader: "alice@external.example",
      toHeader: "me@pgp.example.com",
      subjectHeader: "Already Encrypted",
      dateHeader: "Sun, 27 Dec 2026 10:51:00 -0800",
      messageIdHeader: "<enc-keep-1@external.example>",
      armoredCiphertext:
        "-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----",
    });
    const encCt = getHeaderValue(
      splitRawEmailBytes(alreadyEnc).headerBytes,
      "content-type",
    )!;

    const caseA = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@pgp.example.com",
        subject: "Already Encrypted",
        "content-type": encCt,
      },
      rawBytes: alreadyEnc,
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(
      caseA.message,
      makeBaseEnv({ INBOUND_MODE: "retain_encryption" }),
      ctx,
      { sendRawImpl },
    );

    expect(caseA.forwarded).toHaveLength(1);
    expect(caseA.forwarded[0].rcptTo).toBe("me@example.com");
    expect(sent).toHaveLength(0);

    const plainRaw = encoder.encode(
      'From: alice@external.example\r\nTo: me@pgp.example.com\r\nSubject: Plaintext\r\nContent-Type: text/plain; charset="utf-8"\r\n\r\nEncrypt me on arrival!',
    );
    const caseB = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@pgp.example.com",
        subject: "Plaintext",
        "content-type": 'text/plain; charset="utf-8"',
      },
      rawBytes: plainRaw,
    });

    await handleEmailEvent(
      caseB.message,
      makeBaseEnv({ INBOUND_MODE: "retain_encryption" }),
      ctx,
      { sendRawImpl },
    );

    expect(sent).toHaveLength(1);
    const armored = extractArmoredPgpBlock(sent[0].rawMimeBytes);
    const decrypted = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: armored }),
      decryptionKeys: ownerKeys.privateKey,
      format: "utf8",
    });
    expect(decrypted.data).toContain("Encrypt me on arrival!");
  });

  it("OUTBOUND FALLBACK: sends RFC 3156 multipart/signed when no WKD key exists, or fails closed if requireEncryption=true", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const notFoundFetch = vi.fn(
      async () => new Response("Not Found", { status: 404 }),
    ) as unknown as typeof fetch;

    const signedOnly = await processOutboundEmail(
      {
        to: "nokey@nowkd.example",
        subject: "Signed Only Fallback",
        text: "Verifiable signed plaintext.",
        requireEncryption: false,
      },
      makeBaseEnv(),
      { fetchImpl: notFoundFetch, sendRawImpl },
    );

    expect(signedOnly.mode).toBe("signed_only");
    expect(sent).toHaveLength(1);

    const { headerBytes, bodyBytes } = splitRawEmailBytes(sent[0].rawMimeBytes);
    const ct = getHeaderValue(headerBytes, "content-type")!;
    const extracted = extractMultipartSignedParts(ct, bodyBytes);
    expect(extracted).not.toBeNull();

    const verified = await openpgp.verify({
      message: await openpgp.createMessage({
        binary: extracted!.signedEntityBytes,
      }),
      signature: await openpgp.readSignature({
        armoredSignature: extracted!.signatureArmored,
      }),
      verificationKeys: ownerKeys.publicKey,
    });
    await expect(verified.signatures[0].verified).resolves.toBe(true);

    await expect(
      processOutboundEmail(
        {
          to: "nokey@nowkd.example",
          subject: "Strict",
          text: "Do not send unencrypted",
          requireEncryption: true,
        },
        makeBaseEnv(),
        { fetchImpl: notFoundFetch, sendRawImpl },
      ),
    ).rejects.toBeInstanceOf(OutboundKeyNotFoundError);
  });

  it("serves your own OpenPGP public key via the built-in WKD endpoint on pgp.example.com", async () => {
    const hash = await computeWkdHash("me");
    const ctx = createExecutionContext();

    const keyRes = await worker.fetch(
      new Request(
        `https://pgp.example.com/.well-known/openpgpkey/hu/${hash}?l=me`,
      ),
      makeBaseEnv(),
      ctx,
    );
    expect(keyRes.status).toBe(200);
    expect(keyRes.headers.get("Content-Type")).toBe("application/octet-stream");

    const returnedKey = await openpgp.readKey({
      binaryKey: new Uint8Array(await keyRes.arrayBuffer()),
    });
    expect(returnedKey.getFingerprint().toUpperCase()).toBe(
      ownerKeys.fingerprint,
    );
  });

  it("INBOUND nested multipart/encrypted wrapping multipart/signed unwraps, verifies, and injects banner", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const mockFetch = vi.fn(async () => {
      return new Response(aliceKeys.publicKey.write(), {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    }) as unknown as typeof fetch;

    const innerPlain = encoder.encode(
      'Content-Type: text/plain; charset="utf-8"\r\n\r\nNested signed-then-encrypted body\r\n',
    );
    const detachedSig = await signBinaryPayloadDetached({
      payloadBytes: innerPlain,
      signingKey: aliceKeys.privateKey,
    });
    const signedEntity = buildMultipartSignedEntityBytes({
      signedEntityBytes: innerPlain,
      armoredSignature: detachedSig,
    });
    const armoredCiphertext = await encryptBinaryPayload({
      payloadBytes: signedEntity.entityBytes,
      recipientPublicKey: ownerKeys.publicKey,
    });

    const incoming = buildMultipartEncryptedEmailBytes({
      fromHeader: "alice@external.example",
      toHeader: "me@pgp.example.com",
      subjectHeader: "Nested Sign+Encrypt",
      dateHeader: "Sun, 27 Dec 2026 10:52:00 -0800",
      messageIdHeader: "<nested-1@external.example>",
      armoredCiphertext,
    });
    const ct = getHeaderValue(
      splitRawEmailBytes(incoming).headerBytes,
      "content-type",
    )!;

    const { message, rejected } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@pgp.example.com",
        subject: "Nested Sign+Encrypt",
        "content-type": ct,
      },
      rawBytes: incoming,
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(message, makeBaseEnv(), ctx, {
      fetchImpl: mockFetch,
      sendRawImpl,
    });

    expect(rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    const outSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-decrypted")).toBe("true");
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-signature-status")).toBe(
      "valid",
    );
    const bodyText = new TextDecoder().decode(outSplit.bodyBytes);
    expect(bodyText).toContain("[PGP SIGNATURE VERIFIED]");
    expect(bodyText).toContain("Nested signed-then-encrypted body");
  });

  it("KEY DISCOVERY FALLBACKS: resolves keys via DANE OPENPGPKEY, keys.openpgp.org VKS, Mailvelope, Proton/Ubuntu HKP, and Autocrypt header", async () => {
    const aliceBinary = aliceKeys.publicKey.write();
    const aliceHex = Array.from(aliceBinary)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    // 1. DANE OPENPGPKEY (RFC 7929 via Cloudflare DoH)
    const daneOwner = await computeDaneOpenPgpKeyName("alice@external.example");
    expect(daneOwner).toMatch(/^[0-9a-f]{56}\._openpgpkey\.external\.example$/);
    const daneFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("cloudflare-dns.com/dns-query") && url.includes("type=OPENPGPKEY")) {
        return Response.json({
          Status: 0,
          AD: true,
          Answer: [
            {
              type: 61,
              data: `\\# ${aliceBinary.byteLength} ${aliceHex}`,
            },
          ],
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const daneRes = await discoverPublicKeyViaWkd("alice@external.example", {
      fetchImpl: daneFetch,
      discoveryOrder: ["wkd", "dane"],
      daneRequireDnssec: true,
    });
    expect(daneRes.status).toBe("found");
    expect(daneRes.method).toBe("dane");

    // 2. keys.openpgp.org VKS fallback
    const vksFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("https://keys.openpgp.org/vks/v1/by-email/")) {
        return new Response(aliceKeys.publicKeyArmored, { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const vksRes = await discoverPublicKeyViaWkd("alice@external.example", {
      fetchImpl: vksFetch,
      discoveryOrder: ["wkd", "dane", "keys_openpgp_org"],
    });
    expect(vksRes.status).toBe("found");
    expect(vksRes.method).toBe("keys_openpgp_org");

    // 3. Mailvelope JSON API fallback
    const mailvelopeFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("https://keys.mailvelope.com/api/v1/key")) {
        return Response.json({ publicKeyArmored: aliceKeys.publicKeyArmored });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const mailvelopeRes = await discoverPublicKeyViaWkd("alice@external.example", {
      fetchImpl: mailvelopeFetch,
      discoveryOrder: ["wkd", "mailvelope"],
    });
    expect(mailvelopeRes.status).toBe("found");
    expect(mailvelopeRes.method).toBe("mailvelope");

    // 4. Ubuntu HKP fallback (requires matching User ID email)
    const hkpFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("https://keyserver.ubuntu.com/pks/lookup")) {
        return new Response(aliceKeys.publicKeyArmored, { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const hkpRes = await discoverPublicKeyViaWkd("alice@external.example", {
      fetchImpl: hkpFetch,
      discoveryOrder: ["ubuntu_hkp"],
    });
    expect(hkpRes.status).toBe("found");
    expect(hkpRes.method).toBe("ubuntu_hkp");

    // Reject mismatched UID on unverified HKP
    const mismatchRes = await discoverPublicKeyViaWkd("someone-else@external.example", {
      fetchImpl: hkpFetch,
      discoveryOrder: ["ubuntu_hkp"],
    });
    expect(mismatchRes.status).toBe("not_found");

    // 5. Autocrypt header parsing
    const keyBase64 = btoa(String.fromCharCode(...aliceBinary));
    const parsedAc = await parseAutocryptHeader(
      `addr=alice@external.example; prefer-encrypt=mutual; keydata=${keyBase64}`,
    );
    expect(parsedAc).not.toBeNull();
    expect(parsedAc!.email).toBe("alice@external.example");
  });

  it("STREAMLINED REPLY TOKENS + SINGLE-THREAD HEADERS: r+<token>@ round-trip preserves exact RFC 5322 threading despite Resend SES Message-ID rewriting", async () => {
    const kvStore = new Map<string, string | ArrayBuffer>();
    const mockKv = {
      get: vi.fn(async (key: string, type?: string) => {
        const val = kvStore.get(key);
        if (val === undefined) return null;
        if (type === "json" && typeof val === "string") return JSON.parse(val);
        if (type === "arrayBuffer" && val instanceof ArrayBuffer) return val;
        return val;
      }),
      put: vi.fn(async (key: string, value: string | ArrayBuffer) => {
        kvStore.set(key, value);
      }),
      delete: vi.fn(async (key: string) => {
        kvStore.delete(key);
      }),
    } as unknown as KVNamespace;

    const { sent, sendRawImpl } = createMockResendTransport();
    const mockFetch = vi.fn(async () => {
      return new Response(aliceKeys.publicKey.write(), {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    }) as unknown as typeof fetch;

    const envWithKv = {
      ...makeBaseEnv(),
      PGP_ROUTING_KV: mockKv,
      REPLY_ADDRESS_STYLE: "auto" as const,
    };

    // STEP 1: Inbound encrypted+signed Msg 1 from Alice (<alice-1@external.example>)
    const innerPlain = encoder.encode(
      'Content-Type: text/plain; charset="utf-8"\r\n\r\nThread root from Alice.\r\n',
    );
    const armored1 = await encryptBinaryPayload({
      payloadBytes: innerPlain,
      recipientPublicKey: ownerKeys.publicKey,
      signingKey: aliceKeys.privateKey,
    });
    const rawIn1 = buildMultipartEncryptedEmailBytes({
      fromHeader: '"Alice External" <alice@external.example>',
      toHeader: "me@pgp.example.com",
      subjectHeader: "Single Thread Check",
      dateHeader: "Sun, 27 Dec 2026 17:25:00 -0800",
      messageIdHeader: "<alice-1@external.example>",
      armoredCiphertext: armored1,
    });
    const ct1 = getHeaderValue(splitRawEmailBytes(rawIn1).headerBytes, "content-type")!;

    const { message: msg1, rejected: rej1 } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: '"Alice External" <alice@external.example>',
        to: "me@pgp.example.com",
        subject: "Single Thread Check",
        "message-id": "<alice-1@external.example>",
        "content-type": ct1,
      },
      rawBytes: rawIn1,
    });

    await handleEmailEvent(msg1, envWithKv, createExecutionContext(), {
      fetchImpl: mockFetch,
      sendRawImpl,
    });

    expect(rej1).toHaveLength(0);
    expect(sent).toHaveLength(1);
    const expectedToken = await computeShortReplyToken(
      "alice@external.example",
      "pgp.example.com",
      "me@pgp.example.com",
    );
    const expectedShortAddr = `r+${expectedToken}@pgp.example.com`;
    const in1Split = splitRawEmailBytes(sent[0].rawMimeBytes);

    expect(sent[0].mailFrom).toBe(expectedShortAddr);
    expect(getHeaderValue(in1Split.headerBytes, "reply-to")).toContain(expectedShortAddr);
    // References MUST be seeded with Alice's external Message-ID so Resend/SES rewriting never breaks threading
    expect(getHeaderValue(in1Split.headerBytes, "references")).toContain("<alice-1@external.example>");
    expect(getHeaderValue(in1Split.headerBytes, "x-original-message-id")).toBe("<alice-1@external.example>");

    // STEP 2: Owner hits Reply in Apple Mail -> sends to r+<token>@pgp.example.com
    // Simulate Resend/SES having rewritten Msg 1's Message-ID to <ses-1@us-east-1.amazonses.com>
    const replyRaw = encoder.encode(
      [
        "From: me@example.com",
        `To: ${expectedShortAddr}`,
        "Subject: Re: Single Thread Check",
        "Message-ID: <apple-2@example.com>",
        "In-Reply-To: <ses-1@us-east-1.amazonses.com>",
        "References: <alice-1@external.example> <ses-1@us-east-1.amazonses.com>",
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "Reply from Apple Mail staying in one thread!",
        "",
      ].join("\r\n"),
    );

    const { message: msg2, rejected: rej2 } = createMockForwardableMessage({
      from: "me@example.com",
      to: expectedShortAddr,
      headers: {
        from: "me@example.com",
        to: expectedShortAddr,
        subject: "Re: Single Thread Check",
        "message-id": "<apple-2@example.com>",
        "in-reply-to": "<ses-1@us-east-1.amazonses.com>",
        references: "<alice-1@external.example> <ses-1@us-east-1.amazonses.com>",
        "authentication-results": "mx.cloudflare.net; dmarc=pass; spf=pass; dkim=pass",
        "content-type": 'text/plain; charset="utf-8"',
      },
      rawBytes: replyRaw,
    });

    await handleEmailEvent(msg2, envWithKv, createExecutionContext(), {
      fetchImpl: mockFetch,
      sendRawImpl,
    });

    expect(rej2).toHaveLength(0);
    expect(sent).toHaveLength(2);
    expect(sent[1].rcptTo).toBe("alice@external.example");
    const out2Split = splitRawEmailBytes(sent[1].rawMimeBytes);
    // In-Reply-To MUST be restored to Alice's real external Message-ID (NOT the SES ID)
    expect(getHeaderValue(out2Split.headerBytes, "in-reply-to")).toBe("<alice-1@external.example>");
    const out2Refs = getHeaderValue(out2Split.headerBytes, "references") || "";
    expect(out2Refs).toContain("<alice-1@external.example>");
    expect(out2Refs).toContain("<ses-1@us-east-1.amazonses.com>");
    expect(out2Refs).toContain("<apple-2@example.com>");
  });

  it("FIRST-LINE TO DIRECTIVE: send@pgp.example.com extracts recipient and strips To: from both text/plain and Apple Mail HTML", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const mockFetch = vi.fn(async () => {
      return new Response(aliceKeys.publicKey.write(), {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    }) as unknown as typeof fetch;

    const boundary = "Apple-Mail-Test-Boundary";
    const composeRaw = encoder.encode(
      [
        "From: me@example.com",
        "To: send@pgp.example.com",
        "Subject: Brand New Encrypted Thread",
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "To: alice@external.example",
        "",
        "Hello Alice, started cleanly via send@!",
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        "",
        '<html><body><div>To: <a href="mailto:alice@external.example">alice@external.example</a></div><div><br></div><div>Hello Alice, started cleanly via send@!</div></body></html>',
        `--${boundary}--`,
        "",
      ].join("\r\n"),
    );

    const { message, rejected } = createMockForwardableMessage({
      from: "me@example.com",
      to: "send@pgp.example.com",
      headers: {
        from: "me@example.com",
        to: "send@pgp.example.com",
        subject: "Brand New Encrypted Thread",
        "authentication-results": "mx.cloudflare.net; dmarc=pass",
        "content-type": `multipart/alternative; boundary="${boundary}"`,
      },
      rawBytes: composeRaw,
    });

    await handleEmailEvent(message, makeBaseEnv(), createExecutionContext(), {
      fetchImpl: mockFetch,
      sendRawImpl,
    });

    expect(rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    expect(sent[0].rcptTo).toBe("alice@external.example");
    expect(sent[0].mailFrom).toBe("me@pgp.example.com");

    // Decrypt the sent ciphertext with Alice's private key and verify the `To:` directive was stripped from BOTH plain and HTML
    const outSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    const outCt = getHeaderValue(outSplit.headerBytes, "content-type")!;
    const encPayload = extractMultipartEncryptedPayload(outCt, outSplit.bodyBytes);
    expect(encPayload?.armored).toBeTruthy();

    const decrypted = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: encPayload!.armored! }),
      decryptionKeys: aliceKeys.privateKey,
      format: "utf8",
    });
    const decryptedStr = String(decrypted.data);
    expect(decryptedStr).toContain("Hello Alice, started cleanly via send@!");
    expect(decryptedStr).not.toContain("To: alice@external.example");
    expect(decryptedStr).not.toContain("mailto:alice@external.example");
  });

  it("S/MIME FULL COMPLIANCE (RFC 8551 + RFC 8162): decrypts/verifies inbound S/MIME, auto-caches sender cert, replies in S/MIME, and resolves DANE SMIMEA", async () => {
    async function generateTestSmimeIdentity(email: string, cn: string) {
      const keys = await crypto.subtle.generateKey(
        {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      const cert = new pkijs.Certificate();
      cert.version = 2;
      cert.serialNumber = new asn1js.Integer({ value: Math.floor(Math.random() * 1e9) });
      const rdn = [
        new pkijs.AttributeTypeAndValue({
          type: "2.5.4.3",
          value: new asn1js.Utf8String({ value: cn }),
        }),
        new pkijs.AttributeTypeAndValue({
          type: "1.2.840.113549.1.9.1",
          value: new asn1js.IA5String({ value: email }),
        }),
      ];
      cert.issuer.typesAndValues.push(...rdn);
      cert.subject.typesAndValues.push(...rdn);
      cert.notBefore.value = new Date(Date.now() - 60_000);
      cert.notAfter.value = new Date(Date.now() + 86400_000 * 365);
      const keyPair = keys as CryptoKeyPair;
      await cert.subjectPublicKeyInfo.importKey(keyPair.publicKey);
      await cert.sign(keyPair.privateKey, "SHA-256");

      const pkcs8 = (await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)) as ArrayBuffer;
      const pkcs8B64 = btoa(String.fromCharCode(...new Uint8Array(pkcs8)));
      const privateKeyPem = `-----BEGIN PRIVATE KEY-----\r\n${pkcs8B64}\r\n-----END PRIVATE KEY-----`;
      return { cert, certPem: certToPem(cert), pkcs8, privateKeyPem };
    }

    const ownerSmime = await generateTestSmimeIdentity("me@pgp.example.com", "Gateway Owner");
    const aliceSmime = await generateTestSmimeIdentity("alice@external.example", "Alice External");

    const kvStore = new Map<string, string | ArrayBuffer>();
    const mockKv = {
      get: vi.fn(async (key: string, type?: string) => {
        const val = kvStore.get(key);
        if (val === undefined) return null;
        if (type === "json" && typeof val === "string") return JSON.parse(val);
        if (type === "arrayBuffer" && val instanceof ArrayBuffer) return val;
        return val;
      }),
      put: vi.fn(async (key: string, value: string | ArrayBuffer) => {
        kvStore.set(key, value);
      }),
      delete: vi.fn(async (key: string) => {
        kvStore.delete(key);
      }),
    } as unknown as KVNamespace;

    const { sent, sendRawImpl } = createMockResendTransport();
    const envWithSmime = {
      ...makeBaseEnv(),
      PGP_ROUTING_KV: mockKv,
      SMIME_CERT_PEM: ownerSmime.certPem,
      SMIME_PRIVATE_KEY_PEM: ownerSmime.privateKeyPem,
      OUTBOUND_PROTOCOL: "auto" as const,
      REPLY_ADDRESS_STYLE: "auto" as const,
    };

    // 1. Alice sends an RFC 8551 S/MIME signed + encrypted email to me@pgp.example.com
    const plainEntity = encoder.encode(
      'Content-Type: text/plain; charset="utf-8"\r\n\r\nConfidential S/MIME message from Alice!\r\n',
    );
    const aliceSigned = await signSmimeDetached({
      entityBytes: plainEntity,
      signerCert: aliceSmime.cert,
      signerPrivateKeyPkcs8: aliceSmime.pkcs8,
    });
    const signedMultipart = buildSmimeMultipartSignedEntityBytes({
      canonicalEntityBytes: aliceSigned.canonicalEntityBytes,
      signatureDer: aliceSigned.signatureDer,
    });
    const envelopedDer = await encryptSmimeEnveloped({
      payloadBytes: signedMultipart.entityBytes,
      recipientCert: ownerSmime.cert,
      cipher: "AES-CBC",
    });
    const rawSmimeIn = buildSmimeEnvelopedEmailBytes({
      fromHeader: '"Alice External" <alice@external.example>',
      toHeader: "me@pgp.example.com",
      subjectHeader: "S/MIME Interop Test",
      dateHeader: "Sun, 27 Dec 2026 17:30:00 -0800",
      messageIdHeader: "<alice-smime-1@external.example>",
      envelopedDer,
    });
    const inCt = getHeaderValue(splitRawEmailBytes(rawSmimeIn).headerBytes, "content-type")!;

    const { message: msgIn, rejected: rejIn } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: '"Alice External" <alice@external.example>',
        to: "me@pgp.example.com",
        subject: "S/MIME Interop Test",
        "message-id": "<alice-smime-1@external.example>",
        "content-type": inCt,
        "content-transfer-encoding": "base64",
      },
      rawBytes: rawSmimeIn,
    });

    await handleEmailEvent(msgIn, envWithSmime, createExecutionContext(), { sendRawImpl });

    expect(rejIn).toHaveLength(0);
    expect(sent).toHaveLength(1);
    const deliveredSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    expect(getHeaderValue(deliveredSplit.headerBytes, "x-pgp-decrypted")).toBe("true");
    expect(getHeaderValue(deliveredSplit.headerBytes, "x-pgp-signature-status")).toBe("valid");
    const deliveredText = new TextDecoder().decode(deliveredSplit.bodyBytes);
    expect(deliveredText).toContain("[S/MIME SIGNATURE VERIFIED]");
    expect(deliveredText).toContain("Confidential S/MIME message from Alice!");
    // Alice's X.509 cert was auto-cached in KV
    expect(kvStore.has("smime-cert:alice@external.example")).toBe(true);

    // 2. Owner hits Reply in Apple Mail -> automatically replies in S/MIME to Alice!
    const shortToken = await computeShortReplyToken(
      "alice@external.example",
      "pgp.example.com",
      "me@pgp.example.com",
    );
    const shortAddr = `r+${shortToken}@pgp.example.com`;
    const replyRaw = encoder.encode(
      [
        "From: me@example.com",
        `To: ${shortAddr}`,
        "Subject: Re: S/MIME Interop Test",
        "Message-ID: <apple-smime-2@example.com>",
        "In-Reply-To: <ses-smime-1@us-east-1.amazonses.com>",
        "References: <alice-smime-1@external.example> <ses-smime-1@us-east-1.amazonses.com>",
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "Replying seamlessly in S/MIME from Apple Mail!",
        "",
      ].join("\r\n"),
    );

    const { message: msgReply, rejected: rejReply } = createMockForwardableMessage({
      from: "me@example.com",
      to: shortAddr,
      headers: {
        from: "me@example.com",
        to: shortAddr,
        subject: "Re: S/MIME Interop Test",
        "message-id": "<apple-smime-2@example.com>",
        "in-reply-to": "<ses-smime-1@us-east-1.amazonses.com>",
        references: "<alice-smime-1@external.example> <ses-smime-1@us-east-1.amazonses.com>",
        "authentication-results": "mx.cloudflare.net; dmarc=pass",
        "content-type": 'text/plain; charset="utf-8"',
      },
      rawBytes: replyRaw,
    });

    await handleEmailEvent(msgReply, envWithSmime, createExecutionContext(), { sendRawImpl });

    expect(rejReply).toHaveLength(0);
    expect(sent).toHaveLength(2);
    expect(sent[1].rcptTo).toBe("alice@external.example");
    const outSplit = splitRawEmailBytes(sent[1].rawMimeBytes);
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-protocol")).toBe("smime");
    expect(getHeaderValue(outSplit.headerBytes, "content-type")).toContain("application/pkcs7-mime");
    expect(getHeaderValue(outSplit.headerBytes, "in-reply-to")).toBe("<alice-smime-1@external.example>");

    // Alice decrypts & verifies Owner's S/MIME reply
    const aliceDecrypted = await decryptAndVerifyInboundSmime({
      contentType: getHeaderValue(outSplit.headerBytes, "content-type")!,
      contentTransferEncoding: "base64",
      bodyBytes: outSplit.bodyBytes,
      senderEmail: "me@pgp.example.com",
      recipientCert: aliceSmime.cert,
      recipientPrivateKeyPkcs8: aliceSmime.pkcs8,
    });
    expect(aliceDecrypted.decrypted).toBe(true);
    expect(aliceDecrypted.verification.status).toBe("valid");
    expect(new TextDecoder().decode(aliceDecrypted.plaintextEntityBytes!)).toContain(
      "Replying seamlessly in S/MIME from Apple Mail!",
    );

    // 3. DANE SMIMEA (RFC 8162 TYPE53) discovery
    const smimeaName = await computeDaneSmimeaName("alice@external.example");
    expect(smimeaName).toMatch(/^[0-9a-f]{56}\._smimecert\.external\.example$/);
    const certDer = new Uint8Array(aliceSmime.cert.toSchema().toBER());
    const certHex = Array.from(certDer).map((b) => b.toString(16).padStart(2, "0")).join("");
    const smimeaFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("cloudflare-dns.com/dns-query") && url.includes("type=SMIMEA")) {
        return Response.json({
          Status: 0,
          AD: true,
          Answer: [{ type: 53, data: `3 0 0 ${certHex}` }],
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const smimeaRes = await discoverSmimeCertificate("alice@external.example", {
      fetchImpl: smimeaFetch,
      daneRequireDnssec: true,
    });
    expect(smimeaRes.status).toBe("found");
    expect(smimeaRes.method).toBe("dane_smimea");
  });

  it("MULTI-RECIPIENT GROUP THREAD + PROTOCOL DIRECTIVE: send@pgp.example.com handles To:, Cc:, and Protocol: across plain & Apple Mail HTML", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const mockFetch = vi.fn(async () => {
      return new Response(aliceKeys.publicKey.write(), {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    }) as unknown as typeof fetch;

    const boundary = "Apple-Group-Boundary";
    const groupRaw = encoder.encode(
      [
        "From: me@example.com",
        "To: send@pgp.example.com",
        "Subject: Encrypted Group Kickoff",
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "To: alice@external.example, bob@external.example",
        "Cc: carol@external.example",
        "Protocol: pgp",
        "",
        "Welcome to the encrypted group thread!",
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        "",
        '<html><body><div>To: <a href="mailto:alice@external.example">alice@external.example</a>, <a href="mailto:bob@external.example">bob@external.example</a></div><div>Cc: <a href="mailto:carol@external.example">carol@external.example</a></div><div>Protocol: pgp</div><div><br></div><div>Welcome to the encrypted group thread!</div></body></html>',
        `--${boundary}--`,
        "",
      ].join("\r\n"),
    );

    const { message, rejected } = createMockForwardableMessage({
      from: "me@example.com",
      to: "send@pgp.example.com",
      headers: {
        from: "me@example.com",
        to: "send@pgp.example.com",
        subject: "Encrypted Group Kickoff",
        "authentication-results": "mx.cloudflare.net; dmarc=pass",
        "content-type": `multipart/alternative; boundary="${boundary}"`,
      },
      rawBytes: groupRaw,
    });

    await handleEmailEvent(message, makeBaseEnv(), createExecutionContext(), {
      fetchImpl: mockFetch,
      sendRawImpl,
    });

    expect(rejected).toHaveLength(0);
    // 3 individual per-recipient dispatches (alice, bob, carol)
    expect(sent).toHaveLength(3);
    expect(sent.map((s) => s.rcptTo)).toEqual([
      "alice@external.example",
      "bob@external.example",
      "carol@external.example",
    ]);

    // All 3 copies share the same Message-ID, To:, and Cc: headers so group Reply-All threads cleanly
    const msgIds = sent.map((s) =>
      getHeaderValue(splitRawEmailBytes(s.rawMimeBytes).headerBytes, "message-id"),
    );
    expect(msgIds[0]).toBeTruthy();
    expect(msgIds[1]).toBe(msgIds[0]);
    expect(msgIds[2]).toBe(msgIds[0]);

    const firstSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    expect(getHeaderValue(firstSplit.headerBytes, "to")).toBe(
      "alice@external.example, bob@external.example",
    );
    expect(getHeaderValue(firstSplit.headerBytes, "cc")).toBe(
      "carol@external.example",
    );

    // Decrypt first copy and confirm To:, Cc:, and Protocol: were stripped from BOTH plain and HTML
    const outCt = getHeaderValue(firstSplit.headerBytes, "content-type")!;
    const encPayload = extractMultipartEncryptedPayload(outCt, firstSplit.bodyBytes);
    const decrypted = await openpgp.decrypt({
      message: await openpgp.readMessage({ armoredMessage: encPayload!.armored! }),
      decryptionKeys: aliceKeys.privateKey,
      format: "utf8",
    });
    const text = String(decrypted.data);
    expect(text).toContain("Welcome to the encrypted group thread!");
    expect(text).not.toContain("Protocol: pgp");
    expect(text).not.toContain("Cc: carol@external.example");
  });

  it("ADMIN KV ENDPOINT: /admin/kv enforces Bearer auth and supports pinning, listing, inspecting, and deleting keys", async () => {
    const kvStore = new Map<string, string | ArrayBuffer>();
    const mockKv = {
      get: vi.fn(async (key: string, type?: string) => {
        const val = kvStore.get(key);
        if (val === undefined) return null;
        if (type === "json" && typeof val === "string") return JSON.parse(val);
        if (type === "arrayBuffer" && val instanceof ArrayBuffer) return val;
        return val;
      }),
      put: vi.fn(async (key: string, value: string | ArrayBuffer) => {
        kvStore.set(key, value);
      }),
      delete: vi.fn(async (key: string) => {
        kvStore.delete(key);
      }),
      list: vi.fn(async (opts?: { prefix?: string }) => {
        const prefix = opts?.prefix ?? "";
        const keys = [...kvStore.keys()]
          .filter((k) => k.startsWith(prefix))
          .map((name) => ({ name }));
        return { keys, list_complete: true };
      }),
    } as unknown as KVNamespace;

    const env = {
      ...makeBaseEnv(),
      PGP_ROUTING_KV: mockKv,
      OUTBOUND_API_TOKEN: "super-secret-admin-token",
    };

    // 1. Unauthorized without Bearer token
    const unauth = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv"),
      env,
      createExecutionContext(),
    );
    expect(unauth.status).toBe(401);

    // 2. Pin Alice's OpenPGP public key
    const putRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv/key/alice@external.example", {
        method: "PUT",
        headers: { Authorization: "Bearer super-secret-admin-token" },
        body: aliceKeys.publicKeyArmored,
      }),
      env,
      createExecutionContext(),
    );
    expect(putRes.status).toBe(200);
    const putJson = (await putRes.json()) as { ok: boolean; key: string; fingerprint: string };
    expect(putJson.ok).toBe(true);
    expect(putJson.key).toBe("key:alice@external.example");
    expect(putJson.fingerprint).toBe(aliceKeys.fingerprint);

    // 3. List pinned keys
    const listRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv?prefix=key:", {
        headers: { Authorization: "Bearer super-secret-admin-token" },
      }),
      env,
      createExecutionContext(),
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { count: number; keys: Array<{ name: string }> };
    expect(listJson.count).toBe(1);
    expect(listJson.keys[0].name).toBe("key:alice@external.example");

    // 4. Delete entry
    const delRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv/key:alice@external.example", {
        method: "DELETE",
        headers: { Authorization: "Bearer super-secret-admin-token" },
      }),
      env,
      createExecutionContext(),
    );
    expect(delRes.status).toBe(200);
    expect(kvStore.has("key:alice@external.example")).toBe(false);
  });
});

describe("security, MIME, key-card, health, and SMTPS hardening", () => {
  it("decodes and re-encodes RFC 2047 UTF-8 display names and subjects", () => {
    const encoded = "=?UTF-8?B?UmU6IENhZsOpIPCfkqEgTWVldGluZw==?=";
    expect(decodeRfc2047(encoded)).toBe("Re: Café 💡 Meeting");
    const qEncoded = "=?UTF-8?Q?Hello_Caf=C3=A9?=";
    expect(decodeRfc2047(qEncoded)).toBe("Hello Café");
    const reEncoded = encodeRfc2047Header("Café 💌 Meeting");
    expect(reEncoded).toContain("=?UTF-8?B?");
    expect(decodeRfc2047(reEncoded)).toBe("Café 💌 Meeting");
    expect(encodeRfc2047Header("Plain ASCII Subject")).toBe("Plain ASCII Subject");
  });

  it("decodes quoted-printable soft breaks and injects verification banner without skipping QP", () => {
    const qpBody = encodeQuotedPrintable("Hello=World with soft breaks and Café.");
    const rawPart = new TextEncoder().encode(
      [
        'Content-Type: text/plain; charset="utf-8"',
        "Content-Transfer-Encoding: quoted-printable",
        "",
        qpBody,
      ].join("\r\n"),
    );
    const out = injectVerificationBannerBytes(rawPart, {
      decrypted: true,
      verification: {
        status: "valid",
        signerEmail: "alice@example.com",
        fingerprint: "ABCDEF1234567890ABCDEF1234567890ABCDEF12",
        wkdMethod: "advanced",
        tofuDrift: {
          previousFingerprint: "0000111122223333444455556666777788889999",
          previousSeenAt: "2026-12-01T00:00:00.000Z",
        },
      },
    });
    const decoded = new TextDecoder("utf-8").decode(
      decodeQuotedPrintableBytes(out.subarray(out.indexOf(0x0a) + 1)),
    );
    expect(decoded).toContain("KEY CHANGED (TOFU DRIFT)");
    expect(decoded).toContain("Hello=World with soft breaks");
  });

  it("strips To:/Protocol: directives split across quoted-printable soft breaks", () => {
    const qpPart = new TextEncoder().encode(
      [
        'Content-Type: text/plain; charset="utf-8"',
        "Content-Transfer-Encoding: quoted-printable",
        "",
        "To=3A alice@example.com\r\nProtoc=\r\nol: smime\r\n\r\nSecret message body.",
      ].join("\r\n"),
    );
    const res = extractAndStripComposeDirectives(qpPart);
    expect(res).not.toBeNull();
    expect(res!.to).toEqual(["alice@example.com"]);
    expect(res!.protocol).toBe("smime");
    const decodedOut = new TextDecoder("utf-8").decode(
      decodeQuotedPrintableBytes(res!.cleanedEntityBytes),
    );
    expect(decodedOut).toContain("Secret message body.");
    expect(decodedOut).not.toContain("alice@example.com");
  });

  it("preserves text/calendar parts byte-for-byte untouched during banner injection", () => {
    const boundary = "cal_mix_123";
    const icsPayload = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nEND:VCALENDAR\r\n";
    const entity = new TextEncoder().encode(
      [
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "Please join the meeting.",
        `--${boundary}`,
        'Content-Type: text/calendar; method=REQUEST; charset="utf-8"',
        "",
        icsPayload.trimEnd(),
        `--${boundary}--`,
        "",
      ].join("\r\n"),
    );
    const out = new TextDecoder("utf-8").decode(
      injectVerificationBannerBytes(entity, {
        decrypted: true,
        verification: { status: "valid", signerEmail: "alice@example.com" },
      }),
    );
    expect(out).toContain("[PGP SIGNATURE VERIFIED]");
    expect(out).toContain(icsPayload.trimEnd());
  });

  it("blocks spoofed Authentication-Results headers when Cloudflare reports dmarc=fail", () => {
    const spoofed = new Headers({
      "authentication-results":
        "mx.cloudflare.net; dmarc=fail spf=fail, fake-attacker.example; dmarc=pass",
    });
    expect(hasPassingOutboundAuth(spoofed)).toBe(false);

    const legit = new Headers({
      "authentication-results":
        "mx.cloudflare.net; dmarc=pass spf=pass dkim=pass",
    });
    expect(hasPassingOutboundAuth(legit)).toBe(true);
  });

  it("injects Resend-Idempotency-Key without duplicating existing header", () => {
    const raw = new TextEncoder().encode("From: a@b.com\r\nTo: c@d.com\r\n\r\nHi\r\n");
    const withKey = injectIdempotencyHeader(raw, "idem-12345");
    const txt = new TextDecoder("latin1").decode(withKey);
    expect(txt).toContain("Resend-Idempotency-Key: idem-12345\r\n");
    const secondPass = injectIdempotencyHeader(withKey, "idem-99999");
    expect(new TextDecoder("latin1").decode(secondPass)).toBe(txt);
  });
});


describe("features: multi-domain, policies, Svix webhook, Autocrypt-Gossip, /contact.vcf, and interop hardening", () => {
  it("resolves multi-domain RELAY_DOMAINS_JSON configs for both pgp.example.com and pgp.family.example", () => {
    const env = {
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      DEFAULT_DESTINATION: "owner@example.com",
      RELAY_DOMAINS_JSON: JSON.stringify({
        "pgp.example.com": {
          relayFrom: "me@pgp.example.com",
          defaultDestination: "owner@example.com",
        },
        "pgp.family.example": {
          relayFrom: "member@pgp.family.example",
          defaultDestination: "member@family.example",
        },
      }),
    } as unknown as Env;

    const ownerCfg = getRelayDomainConfig("pgp.example.com", env);
    const groupCfg = getRelayDomainConfig("pgp.family.example", env);
    expect(ownerCfg?.relayFrom).toBe("me@pgp.example.com");
    expect(groupCfg?.relayFrom).toBe("member@pgp.family.example");
    expect(getRelayDomainConfig("unknown.example", env)).toBeNull();
  });

  it("resolves per-correspondent policy with exact-email taking precedence over @domain wildcard", async () => {
    const store = new Map<string, string>([
      [
        "policy:@bank.example",
        JSON.stringify({
          outboundProtocol: "smime",
          requireEncryption: true,
          smimeRsaPadding: "RSAES-PKCS1-v1_5",
        }),
      ],
      [
        "policy:alice@bank.example",
        JSON.stringify({
          outboundProtocol: "pgp",
          requireEncryption: false,
        }),
      ],
    ]);
    const fakeKv = {
      get: async (k: string, type?: string) => {
        const raw = store.get(k) ?? null;
        if (!raw) return null;
        return type === "json" ? JSON.parse(raw) : raw;
      },
    } as unknown as KVNamespace;

    const exact = await resolveCorrespondentPolicy("Alice@Bank.Example", fakeKv);
    expect(exact?.outboundProtocol).toBe("pgp");
    expect(exact?.requireEncryption).toBe(false);

    const wildcard = await resolveCorrespondentPolicy("support@bank.example", fakeKv);
    expect(wildcard?.outboundProtocol).toBe("smime");
    expect(wildcard?.requireEncryption).toBe(true);
    expect(wildcard?.smimeRsaPadding).toBe("RSAES-PKCS1-v1_5");

    const none = await resolveCorrespondentPolicy("nobody@other.example", fakeKv);
    expect(none).toBeNull();
  });

  it("verifies valid Svix HMAC-SHA256 signatures and rejects tampered or stale webhooks", async () => {
    const rawSecretBytes = new TextEncoder().encode("0123456789abcdef0123456789abcdef");
    const secretB64 = bytesToBase64(rawSecretBytes);
    const whsec = `whsec_${secretB64}`;
    const svixId = "msg_test_12345";
    const svixTs = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify({ type: "email.bounced", data: { to: ["bob@example.com"] } });

    const key = await crypto.subtle.importKey(
      "raw",
      rawSecretBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sigBuf = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(`${svixId}.${svixTs}.${body}`),
    );
    const sigHeader = `v1,${bytesToBase64(new Uint8Array(sigBuf))}`;

    const okHeaders = new Headers({
      "svix-id": svixId,
      "svix-timestamp": svixTs,
      "svix-signature": sigHeader,
    });
    expect((await verifySvixSignature(body, okHeaders, whsec)).valid).toBe(true);
    expect((await verifySvixSignature(body + "tampered", okHeaders, whsec)).valid).toBe(false);

    const staleHeaders = new Headers({
      "svix-id": svixId,
      "svix-timestamp": "1600000000",
      "svix-signature": sigHeader,
    });
    expect((await verifySvixSignature(body, staleHeaders, whsec)).valid).toBe(false);
  });

  it("formats RFC-compliant Autocrypt-Gossip headers from peer public keys", async () => {
    const { publicKey } = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "Bob", email: "bob@example.com" }],
    });
    const pubKeyObj = await openpgp.readKey({ armoredKey: publicKey });
    const header = buildAutocryptGossipHeader("bob@example.com", pubKeyObj.write());
    expect(header).toMatch(/^Autocrypt-Gossip: addr=bob@example\.com; keydata=/);
    expect(header?.includes("\r\n ")).toBe(true);
  });

  it("serves RFC 6350 vCard 4.0 at GET /contact.vcf", async () => {
    const { publicKey } = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "Gateway Owner", email: "me@pgp.example.com" }],
    });
    const env = {
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      PGP_PUBLIC_KEY: publicKey,
    } as unknown as Env;

    const res = await worker.fetch(
      new Request("https://pgp.example.com/contact.vcf"),
      env,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/vcard");
    const vcf = await res.text();
    expect(vcf).toContain("BEGIN:VCARD");
    expect(vcf).toContain("VERSION:4.0");
    expect(vcf).toContain("EMAIL;TYPE=INTERNET,PREF:me@pgp.example.com");
    expect(vcf).toContain("KEY;MEDIATYPE=application/pgp-keys:https://pgp.example.com/key.asc");
    expect(vcf).toContain("END:VCARD");
  });

  it("strips echoed internal verification banner from quoted Apple Mail HTML replies", () => {
    const rawHtmlMime = [
      'Content-Type: text/html; charset="utf-8"',
      "Content-Transfer-Encoding: 7bit",
      "",
      '<div>Sounds good!</div><blockquote><div data-pgp-gateway-banner="1">PGP Verified (TOFU)</div><p>Original text</p></blockquote>',
    ].join("\r\n");
    const scrubbed = new TextDecoder().decode(
      stripEchoedVerificationBanner(new TextEncoder().encode(rawHtmlMime)),
    );
    expect(scrubbed).not.toContain('data-pgp-gateway-banner="1"');
    expect(scrubbed).toContain("Sounds good!");
    expect(scrubbed).toContain("Original text");
  });

  it("extracts Proton Mail attached application/pgp-keys (.asc) public key blocks", async () => {
    const { publicKey } = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "Proton Peer", email: "peer@proton.me" }],
    });
    const b64Key = bytesToBase64(new TextEncoder().encode(publicKey));
    const mime = [
      'Content-Type: multipart/mixed; boundary="pm-bnd"',
      "",
      "--pm-bnd",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Hello from Proton!",
      "--pm-bnd",
      'Content-Type: application/pgp-keys; name="publickey - peer@proton.me.asc"',
      "Content-Transfer-Encoding: base64",
      'Content-Disposition: attachment; filename="publickey - peer@proton.me.asc"',
      "",
      b64Key,
      "--pm-bnd--",
      "",
    ].join("\r\n");
    const found = extractAttachedPgpKeysFromMime(new TextEncoder().encode(mime));
    expect(found.length).toBe(1);
    expect(found[0]).toContain("-----BEGIN PGP PUBLIC KEY BLOCK-----");
  });

  it("injects Protected Headers and protected-headers=v1 into rawMimeEntityBase64 outbound replies", () => {
    const raw = new TextEncoder().encode(
      'Content-Type: text/plain; charset="utf-8"\r\n\r\nSecret reply body\r\n',
    );
    const wrapped = new TextDecoder().decode(
      injectProtectedHeadersIntoMimeEntity(
        raw,
        ["Subject: Confidential Deal", "From: me@pgp.example.com", "To: peer@proton.me"],
        true,
      ),
    );
    expect(wrapped).toContain("Subject: Confidential Deal\r\n");
    expect(wrapped).toContain('protected-headers="v1"');
    expect(wrapped).toContain("Secret reply body");
  });

  it("enforces Cloudflare authserv-id anchoring in hasPassingOutboundAuth (fail-closed)", () => {
    const spoofed = new Headers({
      "authentication-results": "evil.attacker.example; dmarc=pass spf=pass dkim=pass",
    });
    expect(hasPassingOutboundAuth(spoofed)).toBe(false);

    const cfPass = new Headers({
      "authentication-results":
        "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass, evil.example; dmarc=fail",
    });
    expect(hasPassingOutboundAuth(cfPass)).toBe(true);

    const cfFail = new Headers({
      "authentication-results":
        "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=fail",
    });
    expect(hasPassingOutboundAuth(cfFail)).toBe(false);
  });

  it("rejects reserved core secret names in PUT /admin/kv/route/*", async () => {
    const fakeKv = {
      get: vi.fn(async () => null),
      put: vi.fn(async () => {}),
      delete: vi.fn(async () => {}),
      list: vi.fn(async () => ({ keys: [], list_complete: true })),
    } as unknown as KVNamespace;
    const testEnv = {
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      OUTBOUND_API_TOKEN: "test-admin-token-1234",
      PGP_ROUTING_KV: fakeKv,
    } as unknown as Env;

    const res = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv/route/member@pgp.family.example", {
        method: "PUT",
        headers: {
          Authorization: "Bearer test-admin-token-1234",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          destination: "member@family.example",
          privateKeySecret: "RESEND_API_KEY",
        }),
      }),
      testEnv,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(400);
  });

  it("rejects oversized POST /webhooks/resend payloads (>256 KiB) with 413", async () => {
    const testEnv = {
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      RESEND_WEBHOOK_SECRET: "whsec_dGVzdHNlY3JldA==",
    } as unknown as Env;

    const res = await worker.fetch(
      new Request("https://pgp.example.com/webhooks/resend", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "x".repeat(270000),
      }),
      testEnv,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(413);
  });

  it("allows household-prefixed secret names (MEMBER_PGP_PRIVATE_KEY) in PUT /admin/kv/route/*", async () => {
    const kvStore = new Map<string, string>();
    const fakeKv = {
      get: vi.fn(async (k: string) => kvStore.get(k) ?? null),
      put: vi.fn(async (k: string, v: string) => {
        kvStore.set(k, v);
      }),
      delete: vi.fn(async (k: string) => {
        kvStore.delete(k);
      }),
      list: vi.fn(async () => ({ keys: [], list_complete: true })),
    } as unknown as KVNamespace;
    const testEnv = {
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      OUTBOUND_API_TOKEN: "test-admin-token-1234",
      PGP_ROUTING_KV: fakeKv,
    } as unknown as Env;

    const res = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv/route/member@pgp.family.example", {
        method: "PUT",
        headers: {
          Authorization: "Bearer test-admin-token-1234",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          destination: "member@family.example",
          privateKeySecret: "MEMBER_PGP_PRIVATE_KEY",
          smimePrivateKeySecret: "MEMBER_SMIME_PRIVATE_KEY_PEM",
        }),
      }),
      testEnv,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(200);
    expect(kvStore.has("route:member@pgp.family.example")).toBe(true);
  });

  it("strips multi-level quoted WARNING / UNSIGNED EMAIL plaintext banners", () => {
    const raw = encoder.encode(
      [
        'Content-Type: text/plain; charset="utf-8"',
        "",
        "My reply text.",
        "",
        "> > [WARNING: UNSIGNED EMAIL]",
        "> > WARNING: Message was not signed.",
        "> > ----------------------------------------",
        "> > Original body line.",
      ].join("\r\n"),
    );
    const cleaned = new TextDecoder().decode(stripEchoedVerificationBanner(raw));
    expect(cleaned).not.toContain("[WARNING: UNSIGNED EMAIL]");
    expect(cleaned).toContain("My reply text.");
    expect(cleaned).toContain("> > Original body line.");
  });
});
