import { env, createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import * as openpgp from "openpgp";
import { beforeAll, describe, expect, it, vi } from "vitest";
import worker, { OutboundKeyNotFoundError, processOutboundEmail } from "../src/index.js";
import {
  buildMultipartSignedEntityBytes,
  bytesToReadableStream,
  concatBytes,
  extractMultipartSignedParts,
  splitRawEmailBytes,
  streamToBytes,
} from "../src/mime.js";
import { signBinaryPayloadDetached, verifyInboundSignature } from "../src/pgp.js";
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

async function generateFixtureKeyPair(name: string, email: string): Promise<KeyPairFixture> {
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

function createMockSendEmailBinding() {
  const sent: Array<{ from: string; to: string; rawBytes: Uint8Array }> = [];
  const binding = {
    async send(msg: { from: string; to: string; raw?: ReadableStream<Uint8Array> | string }) {
      let rawBytes: Uint8Array;
      if (typeof msg.raw === "string") {
        rawBytes = encoder.encode(msg.raw);
      } else if (msg.raw) {
        rawBytes = await streamToBytes(msg.raw);
      } else {
        rawBytes = new Uint8Array(0);
      }
      sent.push({ from: msg.from, to: msg.to, rawBytes });
      return { messageId: `mock-sent-${sent.length}` };
    },
  } as unknown as SendEmail;

  return { binding, sent };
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

describe("Cloudflare Workers Bidirectional PGP Pass-Through Router", () => {
  let ownerKeys: KeyPairFixture;
  let aliceKeys: KeyPairFixture;

  beforeAll(async () => {
    ownerKeys = await generateFixtureKeyPair("Gateway Owner", "pgp-relay@cf-bounce.example.com");
    aliceKeys = await generateFixtureKeyPair("Alice Sender", "alice@external.example");
  });

  it("computes the exact RFC / draft-koch WKD Z-Base-32 hash and URLs", async () => {
    // Official test vector from draft-koch-openpgp-webkey-service:
    // SHA-1("joe.doe") -> Z-Base-32 = "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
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

  it("preserves arbitrary 8bit non-UTF-8 binary attachment bytes bit-for-bit across inbound encryption", async () => {
    const binaryPayload = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0xff, 0xfe, 0x80, 0x00, 0xde, 0xad, 0xbe, 0xef,
    ]);

    const rawHeader = encoder.encode(
      [
        'From: "Alice" <alice@external.example>',
        "To: inbox@cf-bounce.example.com",
        "Subject: 8bit Binary Attachment Test",
        "Date: Sun, 27 Dec 2026 09:00:00 -0800",
        "Message-ID: <bin-test-1@external.example>",
        'Content-Type: application/octet-stream; name="sample.bin"',
        "Content-Transfer-Encoding: 8bit",
        "",
        "",
      ].join("\r\n"),
    );

    const rawEmail = concatBytes(rawHeader, binaryPayload);
    const { binding, sent } = createMockSendEmailBinding();
    const { message, forwarded, rejected } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "inbox@cf-bounce.example.com",
      headers: {
        from: '"Alice" <alice@external.example>',
        to: "inbox@cf-bounce.example.com",
        subject: "8bit Binary Attachment Test",
        "content-type": 'application/octet-stream; name="sample.bin"',
        "content-transfer-encoding": "8bit",
      },
      rawBytes: rawEmail,
    });

    const testEnv: Env = {
      ...(env as unknown as Env),
      EMAIL: binding,
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      DEFAULT_DESTINATION: "me@example.com",
    };

    const ctx = createExecutionContext();
    await worker.email(message, testEnv, ctx);
    await waitOnExecutionContext(ctx);

    expect(rejected).toHaveLength(0);
    expect(forwarded).toHaveLength(0);
    expect(sent).toHaveLength(1);
    expect(sent[0].to).toBe("me@example.com");

    // Decrypt the outbound PGP/MIME message with Owner's private key and verify exact bytes
    const armored = extractArmoredPgpBlock(sent[0].rawBytes);
    const pgpMsg = await openpgp.readMessage({ armoredMessage: armored });
    const decrypted = await openpgp.decrypt({
      message: pgpMsg,
      decryptionKeys: ownerKeys.privateKey,
      format: "binary",
    });

    const decryptedBytes = decrypted.data as Uint8Array;
    const { bodyBytes } = splitRawEmailBytes(decryptedBytes);
    expect(Array.from(bodyBytes)).toEqual(Array.from(binaryPayload));
  });

  it("passes through already PGP/MIME-encrypted inbound mail via message.forward() untouched", async () => {
    const rawEmail = encoder.encode(
      [
        'From: "Alice" <alice@external.example>',
        "To: inbox@cf-bounce.example.com",
        "Subject: Already Encrypted",
        'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b1"',
        "",
        "--b1",
        "Content-Type: application/pgp-encrypted",
        "",
        "Version: 1",
        "--b1",
        "Content-Type: application/octet-stream",
        "",
        "-----BEGIN PGP MESSAGE-----",
        "fake-ciphertext-payload",
        "-----END PGP MESSAGE-----",
        "--b1--",
      ].join("\r\n"),
    );

    const { binding, sent } = createMockSendEmailBinding();
    const { message, forwarded, rejected } = createMockForwardableMessage({
      from: "alice@external.example",
      to: "inbox@cf-bounce.example.com",
      headers: {
        from: '"Alice" <alice@external.example>',
        to: "inbox@cf-bounce.example.com",
        subject: "Already Encrypted",
        "content-type":
          'multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b1"',
      },
      rawBytes: rawEmail,
    });

    const testEnv: Env = {
      ...(env as unknown as Env),
      EMAIL: binding,
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      DEFAULT_DESTINATION: "me@example.com",
    };

    const ctx = createExecutionContext();
    await worker.email(message, testEnv, ctx);
    await waitOnExecutionContext(ctx);

    expect(rejected).toHaveLength(0);
    expect(sent).toHaveLength(0);
    expect(forwarded).toHaveLength(1);
    expect(forwarded[0].rcptTo).toBe("me@example.com");
    expect(forwarded[0].headers?.get("X-PGP-Relay-Action")).toBe("passthrough-pgpmime");
  });

  it("verifies inbound RFC 3156 multipart/signed emails via WKD and detects tampering", async () => {
    const innerEntity = encoder.encode(
      'Content-Type: text/plain; charset="utf-8"\r\n\r\nAuthenticated hello from Alice!\r\n',
    );
    const sig = await signBinaryPayloadDetached({
      payloadBytes: innerEntity,
      signingKey: aliceKeys.privateKey,
    });
    const signed = buildMultipartSignedEntityBytes({
      signedEntityBytes: innerEntity,
      armoredSignature: sig,
    });

    const { bodyBytes } = splitRawEmailBytes(signed.entityBytes);

    // Mock WKD fetch returning Alice's binary public key
    const mockFetch = vi.fn(async () => {
      return new Response(aliceKeys.publicKey.write(), {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    }) as unknown as typeof fetch;

    const validRes = await verifyInboundSignature({
      contentType: signed.contentType,
      bodyBytes,
      senderEmail: "alice@external.example",
      wkdOptions: { fetchImpl: mockFetch },
    });

    expect(validRes.status).toBe("valid");
    expect(validRes.fingerprint).toBe(aliceKeys.fingerprint);
    expect(validRes.wkdMethod).toBe("advanced");

    // Tamper with a single byte in the signed body
    const tamperedBytes = new Uint8Array(bodyBytes);
    const helloIdx = new TextDecoder("latin1").decode(tamperedBytes).indexOf("Authenticated");
    tamperedBytes[helloIdx] = 0x58; // 'A' -> 'X'

    const invalidRes = await verifyInboundSignature({
      contentType: signed.contentType,
      bodyBytes: tamperedBytes,
      senderEmail: "alice@external.example",
      wkdOptions: { fetchImpl: mockFetch },
    });

    expect(invalidRes.status).toBe("invalid");
  });

  it("performs outbound WKD discovery, signs with sender key, and encrypts to recipient key", async () => {
    const { binding, sent } = createMockSendEmailBinding();

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const urlStr = String(input);
      if (urlStr.includes("openpgpkey.external.example")) {
        return new Response(aliceKeys.publicKey.write(), {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const testEnv: Env = {
      ...(env as unknown as Env),
      EMAIL: binding,
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      PGP_PRIVATE_KEY: ownerKeys.privateKeyArmored,
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      DEFAULT_DESTINATION: "me@example.com",
    };

    const result = await processOutboundEmail(
      {
        to: "alice@external.example",
        subject: "Bidirectional E2EE Test",
        text: "Secret signed message for Alice.",
        protectSubject: true,
      },
      testEnv,
      mockFetch,
    );

    expect(result.mode).toBe("encrypted_and_signed");
    expect(result.wkdStatus).toBe("found");
    expect(result.wkdMethod).toBe("advanced");
    expect(sent).toHaveLength(1);

    // Outer Subject should be hidden ("...") because protectSubject = true
    const outerText = new TextDecoder("latin1").decode(sent[0].rawBytes);
    expect(outerText).toContain("Subject: ...\r\n");

    // Alice decrypts AND verifies Owner's signature
    const armored = extractArmoredPgpBlock(sent[0].rawBytes);
    const pgpMsg = await openpgp.readMessage({ armoredMessage: armored });
    const decrypted = await openpgp.decrypt({
      message: pgpMsg,
      decryptionKeys: aliceKeys.privateKey,
      verificationKeys: ownerKeys.publicKey,
      format: "utf8",
    });

    await expect(decrypted.signatures[0].verified).resolves.toBe(true);
    expect(decrypted.data).toContain("Subject: Bidirectional E2EE Test");
    expect(decrypted.data).toContain("Secret signed message for Alice.");
  });

  it("falls back to RFC 3156 multipart/signed when no WKD key exists, or fails closed if requireEncryption=true", async () => {
    const { binding, sent } = createMockSendEmailBinding();
    const notFoundFetch = vi.fn(async () => new Response("Not Found", { status: 404 })) as unknown as typeof fetch;

    const testEnv: Env = {
      ...(env as unknown as Env),
      EMAIL: binding,
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      PGP_PRIVATE_KEY: ownerKeys.privateKeyArmored,
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      DEFAULT_DESTINATION: "me@example.com",
    };

    // 1. requireEncryption = false -> signed_only multipart/signed
    const signedOnly = await processOutboundEmail(
      {
        to: "nokey@nowkd.example",
        subject: "Signed Fallback",
        text: "Plaintext with valid detached PGP signature.",
        requireEncryption: false,
      },
      testEnv,
      notFoundFetch,
    );

    expect(signedOnly.mode).toBe("signed_only");
    expect(sent).toHaveLength(1);

    const { headerBytes, bodyBytes } = splitRawEmailBytes(sent[0].rawBytes);
    const headersText = new TextDecoder("latin1").decode(headerBytes);
    const ctMatch = headersText.match(/Content-Type:\s*(.+)/i);
    expect(ctMatch).not.toBeNull();

    const extracted = extractMultipartSignedParts(ctMatch![1], bodyBytes);
    expect(extracted).not.toBeNull();

    const sig = await openpgp.readSignature({ armoredSignature: extracted!.signatureArmored });
    const verified = await openpgp.verify({
      message: await openpgp.createMessage({ binary: extracted!.signedEntityBytes }),
      signature: sig,
      verificationKeys: ownerKeys.publicKey,
    });
    await expect(verified.signatures[0].verified).resolves.toBe(true);

    // 2. requireEncryption = true -> fails closed with OutboundKeyNotFoundError
    await expect(
      processOutboundEmail(
        {
          to: "nokey@nowkd.example",
          subject: "Must Encrypt",
          text: "Do not send unencrypted.",
          requireEncryption: true,
        },
        testEnv,
        notFoundFetch,
      ),
    ).rejects.toBeInstanceOf(OutboundKeyNotFoundError);
  });

  it("serves your own OpenPGP public key via the built-in WKD endpoint", async () => {
    const hash = await computeWkdHash("pgp-relay");
    const testEnv: Env = {
      ...(env as unknown as Env),
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      DEFAULT_DESTINATION: "me@example.com",
    };

    const ctx = createExecutionContext();
    const policyRes = await worker.fetch(
      new Request("https://cf-bounce.example.com/.well-known/openpgpkey/policy"),
      testEnv,
      ctx,
    );
    expect(policyRes.status).toBe(200);
    expect(policyRes.headers.get("Access-Control-Allow-Origin")).toBe("*");

    const keyRes = await worker.fetch(
      new Request(
        `https://cf-bounce.example.com/.well-known/openpgpkey/hu/${hash}?l=pgp-relay`,
      ),
      testEnv,
      ctx,
    );
    expect(keyRes.status).toBe(200);
    expect(keyRes.headers.get("Content-Type")).toBe("application/octet-stream");

    const returnedKey = await openpgp.readKey({
      binaryKey: new Uint8Array(await keyRes.arrayBuffer()),
    });
    expect(returnedKey.getFingerprint().toUpperCase()).toBe(ownerKeys.fingerprint);
  });

  it("rejects mail loops and oversized inbound messages", async () => {
    const { binding } = createMockSendEmailBinding();
    const testEnv: Env = {
      ...(env as unknown as Env),
      EMAIL: binding,
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      RELAY_DOMAIN: "cf-bounce.example.com",
      RELAY_FROM: "pgp-relay@cf-bounce.example.com",
      DEFAULT_DESTINATION: "me@example.com",
      MAX_RAW_BYTES: "64",
    };

    const ctx = createExecutionContext();

    // Loop header test
    const loopCase = createMockForwardableMessage({
      from: "a@example.com",
      to: "inbox@cf-bounce.example.com",
      headers: { "x-pgp-relay": "1" },
      rawBytes: encoder.encode("small"),
    });
    await worker.email(loopCase.message, testEnv, ctx);
    expect(loopCase.rejected[0]).toMatch(/loop/i);

    // Oversized message test
    const bigCase = createMockForwardableMessage({
      from: "a@example.com",
      to: "inbox@cf-bounce.example.com",
      headers: {},
      rawBytes: new Uint8Array(128),
    });
    await worker.email(bigCase.message, testEnv, ctx);
    expect(bigCase.rejected[0]).toMatch(/size limit/i);
  });
});
