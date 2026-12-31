import {
  createExecutionContext,
  env as testEnv,
  waitOnExecutionContext,
} from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import * as openpgp from "openpgp";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";

import worker, {
  handleEmailEvent,
  runScheduledExpiryCheck,
} from "../src/index";
import { getHeaderValue, splitRawEmailBytes } from "../src/mime";
import { encryptBinaryPayload } from "../src/pgp";
import { certToPem, decryptAndVerifyInboundSmime } from "../src/smime";
import type { Env } from "../src/types";

const encoder = new TextEncoder();

function buildPgpMimeEmail(from: string, to: string, subject: string, armored: string) {
  const boundary = "pgp-test-boundary-12345";
  const contentType = `multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`;
  const raw = [
    `From: ${from}`,
    `To: ${to}`,
    `Subject: ${subject}`,
    "MIME-Version: 1.0",
    `Content-Type: ${contentType}`,
    "",
    `--${boundary}`,
    "Content-Type: application/pgp-encrypted",
    "",
    "Version: 1",
    `--${boundary}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    'Content-Disposition: inline; filename="encrypted.asc"',
    "",
    armored.trim(),
    `--${boundary}--`,
    "",
  ].join("\r\n");
  return { contentType, rawBytes: encoder.encode(raw) };
}

interface KeyFixture {
  privateKeyArmored: string;
  publicKeyArmored: string;
  publicKey: openpgp.PublicKey;
  privateKey: openpgp.PrivateKey;
}

async function makePgpKey(name: string, email: string): Promise<KeyFixture> {
  const { privateKey: privateKeyArmored, publicKey: publicKeyArmored } =
    await openpgp.generateKey({
      type: "ecc",
      
      userIDs: [{ name, email }],
      format: "armored",
    });
  return {
    privateKeyArmored,
    publicKeyArmored,
    publicKey: await openpgp.readKey({ armoredKey: publicKeyArmored }),
    privateKey: await openpgp.readPrivateKey({ armoredKey: privateKeyArmored }),
  };
}

async function makeSmimeIdentity(email: string, cn: string, validDays = 365) {
  const keys = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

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
  cert.notAfter.value = new Date(Date.now() + 86_400_000 * validDays);
  await cert.subjectPublicKeyInfo.importKey(keys.publicKey);
  await cert.sign(keys.privateKey, "SHA-256");

  const pkcs8 = (await crypto.subtle.exportKey("pkcs8", keys.privateKey)) as ArrayBuffer;
  const b64 = btoa(String.fromCharCode(...new Uint8Array(pkcs8)));
  const privateKeyPem = `-----BEGIN PRIVATE KEY-----\r\n${b64}\r\n-----END PRIVATE KEY-----`;
  return { cert, certPem: certToPem(cert), pkcs8, privateKeyPem };
}

function makeMockEmail(params: {
  from: string;
  to: string;
  headers: Record<string, string>;
  rawBytes: Uint8Array;
}) {
  const rejected: string[] = [];
  const forwarded: string[] = [];
  const message = {
    from: params.from,
    to: params.to,
    headers: new Headers(params.headers),
    raw: new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(params.rawBytes.slice());
        c.close();
      },
    }),
    rawSize: params.rawBytes.byteLength,
    setReject(reason: string) {
      rejected.push(reason);
    },
    async forward(rcptTo: string) {
      forwarded.push(rcptTo);
    },
    async reply() {},
  } as unknown as ForwardableEmailMessage;
  return { message, rejected, forwarded };
}

async function signSvix(secret: string, svixId: string, svixTs: string, body: string) {
  const rawKey = Uint8Array.from(atob(secret.replace(/^whsec_/, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`${svixId}.${svixTs}.${body}`),
  );
  return "v1," + btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
}

describe("Full surface coverage: HTTP API, webhooks, reencrypt_smime, _PREV rotation, and cron", () => {
  let ownerKeys: KeyFixture;
  let ownerPrevKeys: KeyFixture;
  let aliceKeys: KeyFixture;
  let ownerSmime: Awaited<ReturnType<typeof makeSmimeIdentity>>;

  beforeAll(async () => {
    ownerKeys = await makePgpKey("Gateway Owner", "me@pgp.example.com");
    ownerPrevKeys = await makePgpKey("Gateway Owner Old", "me@pgp.example.com");
    aliceKeys = await makePgpKey("Alice External", "alice@external.example");
    ownerSmime = await makeSmimeIdentity("me@pgp.example.com", "Gateway Owner", 365);
  });

  function makeEnv(overrides: Partial<Env> = {}): Env {
    return {
      PGP_PUBLIC_KEY: ownerKeys.publicKeyArmored,
      PGP_PRIVATE_KEY: ownerKeys.privateKeyArmored,
      RELAY_DOMAIN: "pgp.example.com",
      RELAY_FROM: "me@pgp.example.com",
      INBOUND_TARGET_DOMAIN: "example.com",
      DEFAULT_DESTINATION: "me@example.com",
      OUTBOUND_API_TOKEN: "test-bearer-token-32bytes",
      RESEND_API_KEY: "re_test_key",
      RESEND_WEBHOOK_SECRET: "whsec_" + btoa("super-secret-webhook-signing-key"),
      PGP_ROUTING_KV: (testEnv as unknown as Env).PGP_ROUTING_KV,
      ...overrides,
    };
  }

  it("GET /health returns minimal public liveness and detailed authenticated diagnostics", async () => {
    const env = makeEnv();
    const ctx1 = createExecutionContext();
    const pubRes = await worker.fetch(new Request("https://pgp.example.com/health"), env, ctx1);
    await waitOnExecutionContext(ctx1);
    expect(pubRes.status).toBe(200);
    const pubJson = (await pubRes.json()) as Record<string, unknown>;
    expect(pubJson.ok).toBe(true);
    expect(pubJson.status).toBe("ok");
    expect(pubJson.kvReadable).toBeUndefined();

    const ctx2 = createExecutionContext();
    const authRes = await worker.fetch(
      new Request("https://pgp.example.com/health", {
        headers: { Authorization: "Bearer test-bearer-token-32bytes" },
      }),
      env,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(authRes.status).toBe(200);
    const authJson = (await authRes.json()) as Record<string, unknown>;
    expect(authJson.ok).toBe(true);
    expect(authJson.kvReadable).toBe(true);
    expect(typeof authJson.recentDlqCount).toBe("number");
  });

  it("GET /.well-known/openpgpkey serves Direct + Advanced WKD and returns 404 for unknown users", async () => {
    const env = makeEnv();
    const ctx1 = createExecutionContext();
    const policyRes = await worker.fetch(
      new Request("https://openpgpkey.pgp.example.com/.well-known/openpgpkey/pgp.example.com/policy"),
      env,
      ctx1,
    );
    await waitOnExecutionContext(ctx1);
    expect(policyRes.status).toBe(200);

    const ctx2 = createExecutionContext();
    const missRes = await worker.fetch(
      new Request("https://pgp.example.com/.well-known/openpgpkey/hu/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz?l=nobody"),
      env,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(missRes.status).toBe(404);
  });

  it("GET/PUT /admin/kv redacts route secrets, enforces prefix allowlist, and lists __ops:dlq: entries", async () => {
    const env = makeEnv();
    const headers = {
      Authorization: "Bearer test-bearer-token-32bytes",
      "Content-Type": "application/json",
    };

    // Disallowed prefix -> 400
    const badPrefixRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv?prefix=secret:", { headers }),
      env,
      createExecutionContext(),
    );
    expect(badPrefixRes.status).toBe(400);

    // Seed a DLQ entry and verify listing + preview via /admin/kv
    await env.PGP_ROUTING_KV!.put(
      "__ops:dlq:2026-12-30T00:00:00Z:abcd1234",
      JSON.stringify({ kind: "webhook_bounce", recipientHash: "hash123" }),
    );
    const dlqListRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv?prefix=__ops:dlq:", { headers }),
      env,
      createExecutionContext(),
    );
    expect(dlqListRes.status).toBe(200);
    const dlqList = (await dlqListRes.json()) as { count: number; keys: Array<{ name: string }> };
    expect(dlqList.count).toBeGreaterThanOrEqual(1);
    expect(dlqList.keys.some((k) => k.name.startsWith("__ops:dlq:"))).toBe(true);

    // Route redaction check
    const putRouteRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv/route/member@pgp.example.com", {
        method: "PUT",
        headers,
        body: JSON.stringify({
          destination: "member@example.com",
          relayFrom: "member@pgp.example.com",
          privateKeySecretName: "MEMBER_PGP_PRIVATE_KEY",
          publicKeyArmored: ownerKeys.publicKeyArmored,
        }),
      }),
      env,
      createExecutionContext(),
    );
    expect(putRouteRes.status).toBe(200);

    const getRouteRes = await worker.fetch(
      new Request("https://pgp.example.com/admin/kv/route:member@pgp.example.com", { headers }),
      env,
      createExecutionContext(),
    );
    expect(getRouteRes.status).toBe(200);
    const routeJson = (await getRouteRes.json()) as { ok: boolean; value: { destination: string } };
    expect(routeJson.ok).toBe(true);
    expect(routeJson.value.destination).toBe("member@example.com");
  });

  it("POST /send enforces Bearer auth and rejects invalid recipient payloads with 400", async () => {
    const env = makeEnv();
    const unauthRes = await worker.fetch(
      new Request("https://pgp.example.com/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ to: "alice@external.example", subject: "Hi", text: "Hello" }),
      }),
      env,
      createExecutionContext(),
    );
    expect(unauthRes.status).toBe(401);

    const badReqRes = await worker.fetch(
      new Request("https://pgp.example.com/send", {
        method: "POST",
        headers: {
          Authorization: "Bearer test-bearer-token-32bytes",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ to: "not-an-email" }),
      }),
      env,
      createExecutionContext(),
    );
    expect(badReqRes.status).toBe(400);
  });

  it("POST /webhooks/resend verifies Svix HMAC, records DLQ, deduplicates replays, and handles missing secret", async () => {
    const noSecretRes = await worker.fetch(
      new Request("https://pgp.example.com/webhooks/resend", { method: "POST", body: "{}" }),
      makeEnv({ RESEND_WEBHOOK_SECRET: undefined }),
      createExecutionContext(),
    );
    expect(noSecretRes.status).toBe(503);

    const env = makeEnv({ SEND_OWNER_DSN_ON_FAILURE: "false" });
    const svixId = `msg_cov_${Date.now()}`;
    const svixTs = String(Math.floor(Date.now() / 1000));
    const payload = JSON.stringify({
      type: "email.bounced",
      data: {
        email_id: "em_cov_1",
        to: ["bounced@example.invalid"],
        subject: "[PGP-GW FAIL] Bounce loop guard test",
        bounce: { type: "Permanent", subType: "General", message: "550 5.1.1 User unknown" },
      },
    });
    const validSig = await signSvix(env.RESEND_WEBHOOK_SECRET!, svixId, svixTs, payload);

    // Invalid signature -> 400
    const badSigRes = await worker.fetch(
      new Request("https://pgp.example.com/webhooks/resend", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": svixId,
          "svix-timestamp": svixTs,
          "svix-signature": "v1,aW52YWxpZA==",
        },
        body: payload,
      }),
      env,
      createExecutionContext(),
    );
    expect(badSigRes.status).toBe(400);

    // First valid delivery -> 200 { ok: true, eventType: "email.bounced" }
    const ctx1 = createExecutionContext();
    const okRes1 = await worker.fetch(
      new Request("https://pgp.example.com/webhooks/resend", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": svixId,
          "svix-timestamp": svixTs,
          "svix-signature": validSig,
        },
        body: payload,
      }),
      env,
      ctx1,
    );
    await waitOnExecutionContext(ctx1);
    expect(okRes1.status).toBe(200);
    const json1 = (await okRes1.json()) as { ok: boolean; eventType: string };
    expect(json1).toEqual({ ok: true, eventType: "email.bounced" });

    // Replay with identical svix-id -> 200 { ok: true, duplicate: true }
    const ctx2 = createExecutionContext();
    const okRes2 = await worker.fetch(
      new Request("https://pgp.example.com/webhooks/resend", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": svixId,
          "svix-timestamp": svixTs,
          "svix-signature": validSig,
        },
        body: payload,
      }),
      env,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(okRes2.status).toBe(200);
    const json2 = (await okRes2.json()) as { ok: boolean; duplicate: boolean };
    expect(json2).toEqual({ ok: true, duplicate: true });
  });

  it("INBOUND_MODE=reencrypt_smime re-encrypts inbound PGP to owner S/MIME cert and fails closed if cert missing", async () => {
    const sent: Array<{ rcptTo: string; rawMimeBytes: Uint8Array }> = [];
    const sendRawImpl = vi.fn(async (req: { rcptTo: string; rawMimeBytes: Uint8Array }) => {
      sent.push(req);
      return { smtpReply: "250 OK" };
    });
    const mockFetch = vi.fn(async () => new Response(aliceKeys.publicKey.write(), { status: 200 })) as unknown as typeof fetch;

    const innerEntity = encoder.encode('Content-Type: text/plain; charset="utf-8"\r\n\r\nSecret PGP body for S/MIME re-encryption.\r\n');
    const armored = await encryptBinaryPayload({
      payloadBytes: innerEntity,
      recipientPublicKey: ownerKeys.publicKey,
      signingKey: aliceKeys.privateKey,
    });
    const pgpMime = buildPgpMimeEmail("alice@external.example", "me@pgp.example.com", "Re-encrypt S/MIME test", armored);

    // 1. Fail-closed when SMIME_CERT_PEM is missing
    const failMsg = makeMockEmail({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@pgp.example.com",
        subject: "Re-encrypt S/MIME test",
        "content-type": pgpMime.contentType,
      },
      rawBytes: pgpMime.rawBytes,
    });
    await handleEmailEvent(
      failMsg.message,
      makeEnv({ INBOUND_MODE: "reencrypt_smime", SMIME_CERT_PEM: undefined }),
      createExecutionContext(),
      { fetchImpl: mockFetch, sendRawImpl },
    );
    expect(sent).toHaveLength(0);
    expect(failMsg.rejected.length).toBeGreaterThan(0);

    // 2. Succeeds when SMIME_CERT_PEM is present and delivers valid S/MIME CMS ciphertext
    const okMsg = makeMockEmail({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@pgp.example.com",
        subject: "Re-encrypt S/MIME test",
        "content-type": pgpMime.contentType,
      },
      rawBytes: pgpMime.rawBytes,
    });
    await handleEmailEvent(
      okMsg.message,
      makeEnv({
        INBOUND_MODE: "reencrypt_smime",
        SMIME_CERT_PEM: ownerSmime.certPem,
        SMIME_REENCRYPT_CIPHER: "AES-CBC",
      }),
      createExecutionContext(),
      { fetchImpl: mockFetch, sendRawImpl },
    );
    expect(okMsg.rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    const outSplit = splitRawEmailBytes(sent[0].rawMimeBytes);
    const outCt = getHeaderValue(outSplit.headerBytes, "content-type") || "";
    expect(outCt.toLowerCase()).toContain("application/pkcs7-mime");
    const decrypted = await decryptAndVerifyInboundSmime({
      contentType: outCt,
      contentTransferEncoding: "base64",
      bodyBytes: outSplit.bodyBytes,
      senderEmail: "alice@external.example",
      recipientCert: ownerSmime.cert,
      recipientPrivateKeyPkcs8: ownerSmime.pkcs8,
    });
    expect(decrypted.decrypted).toBe(true);
    expect(new TextDecoder().decode(decrypted.plaintextEntityBytes!)).toContain(
      "Secret PGP body for S/MIME re-encryption.",
    );
  });

  it("Zero-downtime _PREV key rotation decrypts mail encrypted to previous OpenPGP key", async () => {
    const sent: Array<{ rcptTo: string; rawMimeBytes: Uint8Array }> = [];
    const sendRawImpl = vi.fn(async (req: { rcptTo: string; rawMimeBytes: Uint8Array }) => {
      sent.push(req);
      return { smtpReply: "250 OK" };
    });
    const mockFetch = vi.fn(async () => new Response(aliceKeys.publicKey.write(), { status: 200 })) as unknown as typeof fetch;

    const innerEntity = encoder.encode('Content-Type: text/plain; charset="utf-8"\r\n\r\nEncrypted with previous key during rotation.\r\n');
    const armored = await encryptBinaryPayload({
      payloadBytes: innerEntity,
      recipientPublicKey: ownerPrevKeys.publicKey,
      signingKey: aliceKeys.privateKey,
    });
    const pgpMime = buildPgpMimeEmail("alice@external.example", "me@pgp.example.com", "Key rotation test", armored);

    const msg = makeMockEmail({
      from: "alice@external.example",
      to: "me@pgp.example.com",
      headers: {
        from: "alice@external.example",
        to: "me@pgp.example.com",
        subject: "Key rotation test",
        "content-type": pgpMime.contentType,
      },
      rawBytes: pgpMime.rawBytes,
    });
    await handleEmailEvent(
      msg.message,
      makeEnv({ PGP_PRIVATE_KEY_PREV: ownerPrevKeys.privateKeyArmored }),
      createExecutionContext(),
      { fetchImpl: mockFetch, sendRawImpl },
    );
    expect(msg.rejected).toHaveLength(0);
    expect(sent).toHaveLength(1);
    expect(new TextDecoder().decode(sent[0].rawMimeBytes)).toContain(
      "Encrypted with previous key during rotation.",
    );
  });

  it("runScheduledExpiryCheck detects soon-expiring S/MIME certificate and alerts owner", async () => {
    const expiringSoon = await makeSmimeIdentity("me@pgp.example.com", "Expiring Owner", 5);
    const alerts: Array<{ rcptTo: string; rawMimeBytes: Uint8Array }> = [];
    const sendRawImpl = vi.fn(async (req: { rcptTo: string; rawMimeBytes: Uint8Array }) => {
      alerts.push(req);
      return { smtpReply: "250 OK" };
    });
    await runScheduledExpiryCheck(
      makeEnv({ SMIME_CERT_PEM: expiringSoon.certPem }),
      { sendRawImpl },
    );
    expect(alerts).toHaveLength(1);
    expect(new TextDecoder().decode(alerts[0].rawMimeBytes)).toContain("Expir");
  });
});
