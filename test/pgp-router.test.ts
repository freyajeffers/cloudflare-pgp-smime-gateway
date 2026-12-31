import { env, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it, vi } from "vitest";
import worker, {
  handleEmailEvent,
  OutboundKeyNotFoundError,
  processOutboundEmail,
  type RuntimeDeps,
} from "../src/index.js";
import {
  buildMultipartEncryptedEmailBytes,
  buildMultipartSignedEntityBytes,
  bytesToReadableStream,
  concatBytes,
  extractMultipartSignedParts,
  getHeaderValue,
  splitRawEmailBytes,
} from "../src/mime.js";
import {
  encryptBinaryPayload,
  signBinaryPayloadDetached,
} from "../src/pgp.js";
import {
  dotStuffMimeBytes,
  sendRawEmailViaResendSmtp,
  unstuffSmtpData,
  type SmtpSendParams,
} from "../src/resend.js";
import type { Env } from "../src/types.js";
import { buildWkdUrls, computeWkdHash } from "../src/wkd.js";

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

describe("Cloudflare Workers Bidirectional PGP Email Gateway (Resend SMTPS + WKD)", () => {
  let ownerKeys: KeyPairFixture;
  let aliceKeys: KeyPairFixture;

  beforeAll(async () => {
    ownerKeys = await generateFixtureKeyPair(
      "Gateway Owner",
      "pgp-relay@cf-bounce.example.com",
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
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      INBOUND_TARGET_DOMAIN: "example.com",
      DEFAULT_DESTINATION: "me@example.com",
      INBOUND_MODE: "decrypt_to_plaintext",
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
      encoder.encode("From: pgp-relay@cf-bounce.example.com\r\nTo: alice@external.example\r\n\r\n.leading-dot-line\r\n"),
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
        mailFrom: "pgp-relay@cf-bounce.example.com",
        rcptTo: "alice@external.example",
        rawMimeBytes: rawWithLeadingDotAndBinary,
      },
      {
        apiKey: "re_secret_123",
        ehloDomain: "cf-bounce.example.com",
        connectImpl: mockConnect,
      },
    );

    expect(res.smtpReply).toContain("resend-123");
    const transcript = new TextDecoder("latin1").decode(
      concatBytes(...writtenChunks),
    );
    expect(transcript).toContain("EHLO cf-bounce.example.com\r\n");
    expect(transcript).toContain(`AUTH PLAIN ${btoa("\0resend\0re_secret_123")}\r\n`);
    expect(transcript).toContain("MAIL FROM:<pgp-relay@cf-bounce.example.com>\r\n");
    expect(transcript).toContain("RCPT TO:<alice@external.example>\r\n");
    expect(transcript).toContain("\r\n..leading-dot-line\r\n");
  });

  it("OUTBOUND: accepts plaintext email to out+alice=external.example@..., discovers WKD key, signs+encrypts, and sends via Resend", async () => {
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

    const rawOutboundPlaintext = encoder.encode(
      [
        "From: me@example.com",
        "To: out+alice=external.example@cf-bounce.example.com",
        "Subject: Plaintext outbound to sign and encrypt",
        "Content-Type: text/plain; charset=\"utf-8\"",
        "",
        "Hi Alice, this was sent in plaintext from Apple Mail and signed+encrypted by my Worker!",
      ].join("\r\n"),
    );

    const { message, rejected } = createMockForwardableMessage({
      from: "me@example.com",
      to: "out+alice=external.example@cf-bounce.example.com",
      headers: {
        from: "me@example.com",
        to: "out+alice=external.example@cf-bounce.example.com",
        subject: "Plaintext outbound to sign and encrypt",
        "authentication-results": "mx.cloudflare.net; dmarc=pass; spf=pass; dkim=pass",
        "content-type": 'text/plain; charset="utf-8"',
      },
      rawBytes: rawOutboundPlaintext,
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(message, makeBaseEnv(), ctx, {
      fetchImpl: mockFetch,
      sendRawImpl,
    });
    await waitOnExecutionContext(ctx);

    expect(rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    expect(sent[0].rcptTo).toBe("alice@external.example");

    // Alice decrypts AND verifies Owner's signature
    const armored = extractArmoredPgpBlock(sent[0].rawMimeBytes);
    const pgpMsg = await openpgp.readMessage({ armoredMessage: armored });
    const decrypted = await openpgp.decrypt({
      message: pgpMsg,
      decryptionKeys: aliceKeys.privateKey,
      verificationKeys: ownerKeys.publicKey,
      format: "utf8",
    });

    await expect(decrypted.signatures[0].verified).resolves.toBe(true);
    expect(decrypted.data).toContain("signed+encrypted by my Worker");
  });

  it("OUTBOUND SECURITY: rejects spoofed outbound trigger without passing DMARC/SPF+DKIM", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();
    const { message, rejected } = createMockForwardableMessage({
      from: "me@example.com",
      to: "out+alice=external.example@cf-bounce.example.com",
      headers: {
        from: "me@example.com",
        to: "out+alice=external.example@cf-bounce.example.com",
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

  it("INBOUND (decrypt_to_plaintext): verifies WKD signature, decrypts 8bit binary attachment bit-for-bit, restores Protected Subject, and forwards plaintext to your domain", async () => {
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

    const innerPlaintextEntity = concatBytes(
      encoder.encode(
        [
          "Subject: Secret Restored Subject",
          'Content-Type: application/octet-stream; name="raw8bit.bin"',
          "Content-Transfer-Encoding: 8bit",
          "",
          "",
        ].join("\r\n"),
      ),
      binary8BitAttachment,
    );

    const armoredCiphertext = await encryptBinaryPayload({
      payloadBytes: innerPlaintextEntity,
      recipientPublicKey: ownerKeys.publicKey,
      signingKey: aliceKeys.privateKey,
    });

    const incomingEncryptedEmail = buildMultipartEncryptedEmailBytes({
      fromHeader: '"Alice External" <alice@external.example>',
      toHeader: "me@cf-bounce.example.com",
      subjectHeader: "...",
      dateHeader: "Sun, 27 Dec 2026 10:30:00 -0800",
      messageIdHeader: "<enc-in-1@external.example>",
      armoredCiphertext,
    });

    const { headerBytes } = splitRawEmailBytes(incomingEncryptedEmail);
    const incomingCt = getHeaderValue(headerBytes, "content-type")!;

    const { message, forwarded, rejected } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@cf-bounce.example.com",
      headers: {
        from: '"Alice External" <alice@external.example>',
        to: "me@cf-bounce.example.com",
        subject: "...",
        "content-type": incomingCt,
      },
      rawBytes: incomingEncryptedEmail,
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(
      message,
      makeBaseEnv({ INBOUND_MODE: "decrypt_to_plaintext" }),
      ctx,
      { fetchImpl: mockFetch, sendRawImpl },
    );
    await waitOnExecutionContext(ctx);

    expect(rejected).toHaveLength(0);
    expect(forwarded).toHaveLength(0);
    expect(sent).toHaveLength(1);
    // Dynamic mapping: me@cf-bounce.example.com -> me@example.com
    expect(sent[0].rcptTo).toBe("me@example.com");

    const outSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    expect(getHeaderValue(outSplit.headerBytes, "subject")).toBe(
      "Secret Restored Subject",
    );
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-decrypted")).toBe("true");
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-signature-status")).toBe(
      "valid",
    );
    expect(
      getHeaderValue(outSplit.headerBytes, "x-pgp-signer-fingerprint"),
    ).toBe(aliceKeys.fingerprint);
    // Exact 8bit binary attachment bytes survived decryption -> plaintext delivery!
    expect(Array.from(outSplit.bodyBytes)).toEqual(
      Array.from(binary8BitAttachment),
    );
  });

  it("INBOUND (retain_encryption): passes already-encrypted mail through untouched AND encrypts plaintext inbound mail", async () => {
    const { sent, sendRawImpl } = createMockResendTransport();

    // Case A: Already PGP/MIME encrypted -> forwarded untouched via message.forward()
    const alreadyEnc = buildMultipartEncryptedEmailBytes({
      fromHeader: "alice@external.example",
      toHeader: "me@cf-bounce.example.com",
      subjectHeader: "Already Encrypted",
      dateHeader: "Sun, 27 Dec 2026 10:31:00 -0800",
      messageIdHeader: "<enc-keep-1@external.example>",
      armoredCiphertext: "-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----",
    });
    const encCt = getHeaderValue(splitRawEmailBytes(alreadyEnc).headerBytes, "content-type")!;

    const caseA = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@cf-bounce.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@cf-bounce.example.com",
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
    expect(caseA.forwarded[0].headers?.get("X-PGP-Decrypted")).toBe("false");
    expect(sent).toHaveLength(0);

    // Case B: Plaintext inbound in retain_encryption mode -> encrypted to Owner's public key
    const plainRaw = encoder.encode(
      'From: alice@external.example\r\nTo: me@cf-bounce.example.com\r\nSubject: Plaintext\r\nContent-Type: text/plain; charset="utf-8"\r\n\r\nEncrypt me on arrival!',
    );
    const caseB = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@cf-bounce.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@cf-bounce.example.com",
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

  it("serves your own OpenPGP public key via the built-in WKD endpoint", async () => {
    const hash = await computeWkdHash("pgp-relay");
    const ctx = createExecutionContext();

    const keyRes = await worker.fetch(
      new Request(
        `https://cf-bounce.example.com/.well-known/openpgpkey/hu/${hash}?l=pgp-relay`,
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

  it("INBOUND nested multipart/encrypted wrapping multipart/signed unwraps and verifies cleanly", async () => {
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
      toHeader: "me@cf-bounce.example.com",
      subjectHeader: "Nested Sign+Encrypt",
      dateHeader: "Sun, 27 Dec 2026 10:32:00 -0800",
      messageIdHeader: "<nested-1@external.example>",
      armoredCiphertext,
    });
    const ct = getHeaderValue(splitRawEmailBytes(incoming).headerBytes, "content-type")!;

    const { message, rejected } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "me@cf-bounce.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@cf-bounce.example.com",
        subject: "Nested Sign+Encrypt",
        "content-type": ct,
      },
      rawBytes: incoming,
    });

    const ctx = createExecutionContext();
    await handleEmailEvent(
      message,
      makeBaseEnv({ INBOUND_MODE: "decrypt_to_plaintext" }),
      ctx,
      { fetchImpl: mockFetch, sendRawImpl },
    );

    expect(rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    const outSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-decrypted")).toBe("true");
    expect(getHeaderValue(outSplit.headerBytes, "x-pgp-signature-status")).toBe("valid");
    expect(new TextDecoder().decode(outSplit.bodyBytes)).toContain(
      "Nested signed-then-encrypted body",
    );
  });
});
