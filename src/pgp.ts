import * as openpgp from "openpgp";
import {
  detectEncryptedKind,
  detectInlineSigned,
  extractInlinePgpMessage,
  extractMultipartEncryptedPayload,
  extractMultipartSignedParts,
  getHeaderValue,
  normalizeDecryptedMimeEntity,
  splitRawEmailBytes,
} from "./mime.js";
import type {
  InboundProcessResult,
  SignatureVerificationResult,
} from "./types.js";
import { discoverPublicKeyViaWkd, type WkdLookupOptions } from "./wkd.js";

/**
 * Loads an ASCII-armored OpenPGP private key and decrypts it if a passphrase is provided.
 */
let cachedPrivateKeyEntry: {
  armoredKey: string;
  passphrase?: string;
  key: openpgp.PrivateKey;
} | null = null;

export async function loadPrivateKey(
  armoredKey: string,
  passphrase?: string,
): Promise<openpgp.PrivateKey> {
  if (
    cachedPrivateKeyEntry &&
    cachedPrivateKeyEntry.armoredKey === armoredKey &&
    cachedPrivateKeyEntry.passphrase === passphrase
  ) {
    return cachedPrivateKeyEntry.key;
  }
  const privateKey = await openpgp.readPrivateKey({ armoredKey });
  let resolved: openpgp.PrivateKey;
  if (privateKey.isDecrypted()) {
    resolved = privateKey;
  } else {
    if (!passphrase) {
      throw new Error(
        "PGP_PRIVATE_KEY is encrypted but PGP_PRIVATE_KEY_PASSPHRASE is not set",
      );
    }
    resolved = await openpgp.decryptKey({ privateKey, passphrase });
  }
  cachedPrivateKeyEntry = { armoredKey, passphrase, key: resolved };
  return resolved;
}

/**
 * Encrypts a binary-safe Uint8Array MIME entity to a recipient's OpenPGP public key.
 * Optionally signs simultaneously (RFC 3156 combined sign+encrypt).
 */
export async function encryptBinaryPayload(params: {
  payloadBytes: Uint8Array;
  recipientPublicKey: openpgp.Key;
  signingKey?: openpgp.PrivateKey;
}): Promise<string> {
  const message = await openpgp.createMessage({
    binary: params.payloadBytes,
  });

  const encrypted = await openpgp.encrypt({
    message,
    encryptionKeys: params.recipientPublicKey,
    signingKeys: params.signingKey,
    format: "armored",
  });

  return encrypted as string;
}

/**
 * Creates an ASCII-armored detached PGP signature over a binary-safe Uint8Array MIME entity
 * (for RFC 3156 `multipart/signed`).
 */
export async function signBinaryPayloadDetached(params: {
  payloadBytes: Uint8Array;
  signingKey: openpgp.PrivateKey;
}): Promise<string> {
  const message = await openpgp.createMessage({
    binary: params.payloadBytes,
  });

  const signature = await openpgp.sign({
    message,
    signingKeys: params.signingKey,
    detached: true,
    format: "armored",
  });

  return signature as string;
}

/**
 * Resolves a sender's public key via WKD (or uses an explicit override key).
 */
async function resolveSenderVerificationKey(params: {
  senderEmail: string;
  wkdOptions?: WkdLookupOptions;
  overrideSenderKey?: openpgp.Key;
}): Promise<{ key?: openpgp.Key; wkdMethod?: string; detail?: string }> {
  if (params.overrideSenderKey) {
    return { key: params.overrideSenderKey, wkdMethod: "override" };
  }
  const wkdResult = await discoverPublicKeyViaWkd(
    params.senderEmail,
    params.wkdOptions,
  );
  if (wkdResult.status !== "found" || !wkdResult.publicKeyBytes) {
    return {
      detail: wkdResult.error ?? "Sender public key not found via WKD",
    };
  }
  const key = await openpgp.readKey({ binaryKey: wkdResult.publicKeyBytes });
  return { key, wkdMethod: wkdResult.method };
}

/**
 * Verifies an unencrypted inbound email's PGP signature (RFC 3156 `multipart/signed`
 * or inline cleartext `-----BEGIN PGP SIGNED MESSAGE-----`) using WKD key discovery.
 */

async function verifyAnyOpenPgpSignature(
  signatures: Array<{ verified: Promise<boolean>; keyID?: { toHex(): string } }>,
): Promise<{ valid: boolean; reason?: string }> {
  if (!signatures || signatures.length === 0) {
    return { valid: false, reason: "No OpenPGP signatures found" };
  }
  const settled = await Promise.allSettled(signatures.map((sig) => sig.verified));
  let firstError: string | undefined;
  for (const res of settled) {
    if (res.status === "fulfilled" && res.value === true) {
      return { valid: true };
    }
    if (res.status === "rejected" && !firstError) {
      firstError = res.reason instanceof Error ? res.reason.message : String(res.reason);
    }
  }
  return { valid: false, reason: firstError || "Signature verification failed" };
}

export async function verifyInboundSignature(params: {
  contentType: string;
  bodyBytes: Uint8Array;
  senderEmail: string;
  wkdOptions?: WkdLookupOptions;
  overrideSenderKey?: openpgp.Key;
}): Promise<SignatureVerificationResult> {
  const multipartParts = extractMultipartSignedParts(
    params.contentType,
    params.bodyBytes,
  );
  const isInline = !multipartParts && detectInlineSigned(params.bodyBytes);

  if (!multipartParts && !isInline) {
    return { status: "unsigned", signerEmail: params.senderEmail };
  }

  const resolved = await resolveSenderVerificationKey({
    senderEmail: params.senderEmail,
    wkdOptions: params.wkdOptions,
    overrideSenderKey: params.overrideSenderKey,
  });

  if (!resolved.key) {
    return {
      status: "no_key",
      signerEmail: params.senderEmail,
      detail: resolved.detail,
    };
  }

  const verificationKey = resolved.key;
  const wkdMethod = resolved.wkdMethod;

  try {
    if (multipartParts) {
      const signature = await openpgp.readSignature({
        armoredSignature: multipartParts.signatureArmored,
      });
      const binaryMsg = await openpgp.createMessage({
        binary: multipartParts.signedEntityBytes,
      });

      const verificationResult = await openpgp.verify({
        message: binaryMsg,
        signature,
        verificationKeys: verificationKey,
      });

      const firstSig = verificationResult.signatures[0];
      if (!firstSig) {
        return {
          status: "invalid",
          signerEmail: params.senderEmail,
          wkdMethod,
          detail: "No signature packet found",
        };
      }

      try {
        await firstSig.verified;
        return {
          status: "valid",
          fingerprint: verificationKey.getFingerprint().toUpperCase(),
          signerEmail: params.senderEmail,
          wkdMethod,
        };
      } catch (verifyErr) {
        return {
          status: "invalid",
          fingerprint: verificationKey.getFingerprint().toUpperCase(),
          signerEmail: params.senderEmail,
          wkdMethod,
          detail:
            verifyErr instanceof Error ? verifyErr.message : String(verifyErr),
        };
      }
    }

    // Inline cleartext signed message
    const cleartextStr = new TextDecoder("utf-8", { fatal: false }).decode(
      params.bodyBytes,
    );
    const cleartextMessage = await openpgp.readCleartextMessage({
      cleartextMessage: cleartextStr,
    });

    const verificationResult = await openpgp.verify({
      message: cleartextMessage,
      verificationKeys: verificationKey,
    });

    const firstSig = verificationResult.signatures[0];
    if (!firstSig) {
      return {
        status: "invalid",
        signerEmail: params.senderEmail,
        wkdMethod,
        detail: "No inline signature packet found",
      };
    }

    try {
      await firstSig.verified;
      return {
        status: "valid",
        fingerprint: verificationKey.getFingerprint().toUpperCase(),
        signerEmail: params.senderEmail,
        wkdMethod,
      };
    } catch (verifyErr) {
      return {
        status: "invalid",
        fingerprint: verificationKey.getFingerprint().toUpperCase(),
        signerEmail: params.senderEmail,
        wkdMethod,
        detail:
          verifyErr instanceof Error ? verifyErr.message : String(verifyErr),
      };
    }
  } catch (err) {
    return {
      status: "error",
      signerEmail: params.senderEmail,
      wkdMethod,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Full inbound decrypt + verify pipeline:
 * - If PGP/MIME or inline PGP encrypted: decrypts with `privateKey` (binary-safe Uint8Array)
 *   and verifies either combined OpenPGP signatures OR nested inner `multipart/signed` signatures
 *   against the sender's WKD public key, returning clean plaintext MIME entity bytes.
 * - If signed-only plaintext: verifies signature via WKD and leaves message ready for forwarding.
 * - If unsigned plaintext: returns unsigned_plaintext.
 */
export async function decryptAndVerifyInboundEmail(params: {
  contentType: string;
  bodyBytes: Uint8Array;
  senderEmail: string;
  privateKey: openpgp.PrivateKey;
  verifySender?: boolean;
  wkdOptions?: WkdLookupOptions;
  overrideSenderKey?: openpgp.Key;
}): Promise<InboundProcessResult> {
  const encryptedKind = detectEncryptedKind(params.contentType, params.bodyBytes);

  // Path 1: Encrypted inbound message (PGP/MIME or Inline PGP) -> decrypt & verify -> plaintext
  if (encryptedKind) {
    let pgpMessage: openpgp.Message<Uint8Array>;

    if (encryptedKind === "pgpmime") {
      const extracted = extractMultipartEncryptedPayload(
        params.contentType,
        params.bodyBytes,
      );
      if (!extracted) {
        throw new Error("Malformed RFC 3156 multipart/encrypted payload");
      }
      pgpMessage = extracted.armored
        ? await openpgp.readMessage({ armoredMessage: extracted.armored })
        : await openpgp.readMessage({ binaryMessage: extracted.binary! });
    } else {
      const armored = extractInlinePgpMessage(params.bodyBytes);
      if (!armored) {
        throw new Error("Malformed inline PGP MESSAGE block");
      }
      pgpMessage = await openpgp.readMessage({ armoredMessage: armored });
    }

    const shouldVerify = params.verifySender !== false;
    const resolvedSender = shouldVerify
      ? await resolveSenderVerificationKey({
          senderEmail: params.senderEmail,
          wkdOptions: params.wkdOptions,
          overrideSenderKey: params.overrideSenderKey,
        })
      : {};

    const decryptResult = await openpgp.decrypt({
      message: pgpMessage,
      decryptionKeys: params.privateKey,
      verificationKeys: resolvedSender.key,
      format: "binary",
    });

    let decryptedBytes = decryptResult.data as Uint8Array;
    let verification: SignatureVerificationResult = {
      status: "unsigned",
      signerEmail: params.senderEmail,
    };

    // Check combined OpenPGP packet signature first (standard RFC 3156 §6.2)
    if (decryptResult.signatures && decryptResult.signatures.length > 0) {
      if (!resolvedSender.key) {
        verification = {
          status: "no_key",
          signerEmail: params.senderEmail,
          detail: resolvedSender.detail,
        };
      } else {
        try {
          const __sigRes = await verifyAnyOpenPgpSignature(decryptResult.signatures); if (!__sigRes.valid) throw new Error(__sigRes.reason);
          verification = {
            status: "valid",
            fingerprint: resolvedSender.key.getFingerprint().toUpperCase(),
            signerEmail: params.senderEmail,
            wkdMethod: resolvedSender.wkdMethod,
          };
        } catch (verifyErr) {
          verification = {
            status: "invalid",
            fingerprint: resolvedSender.key.getFingerprint().toUpperCase(),
            signerEmail: params.senderEmail,
            wkdMethod: resolvedSender.wkdMethod,
            detail:
              verifyErr instanceof Error ? verifyErr.message : String(verifyErr),
          };
        }
      }
    }

    // Check if the decrypted MIME payload is itself a nested RFC 3156 multipart/signed entity
    const innerSplit = splitRawEmailBytes(decryptedBytes);
    const innerContentType = innerSplit.separator
      ? getHeaderValue(innerSplit.headerBytes, "content-type") || ""
      : "";
    const innerRestoredSubject = innerSplit.separator
      ? getHeaderValue(innerSplit.headerBytes, "subject") ?? undefined
      : undefined;

    if (
      innerContentType.toLowerCase().includes("multipart/signed") &&
      innerContentType.toLowerCase().includes("application/pgp-signature")
    ) {
      if (shouldVerify) {
        verification = await verifyInboundSignature({
          contentType: innerContentType,
          bodyBytes: innerSplit.bodyBytes,
          senderEmail: params.senderEmail,
          wkdOptions: params.wkdOptions,
          overrideSenderKey: resolvedSender.key,
        });
      }
      // Unwrap Part 1 so the recipient receives clean plaintext MIME without raw signature.asc wrapper
      const innerParts = extractMultipartSignedParts(
        innerContentType,
        innerSplit.bodyBytes,
      );
      if (innerParts) {
        decryptedBytes = innerParts.signedEntityBytes;
      }
    }

    const normalized = normalizeDecryptedMimeEntity(decryptedBytes);
    return {
      decrypted: true,
      mode:
        encryptedKind === "pgpmime" ? "pgpmime_decrypted" : "inline_decrypted",
      verification,
      plaintextEntityBytes: normalized.mimeEntityBytes,
      restoredSubject: normalized.restoredSubject ?? innerRestoredSubject,
    };
  }

  // Path 2: Unencrypted inbound message -> verify signature if present
  const verifyResult =
    params.verifySender === false
      ? ({ status: "unsigned", signerEmail: params.senderEmail } as const)
      : await verifyInboundSignature({
          contentType: params.contentType,
          bodyBytes: params.bodyBytes,
          senderEmail: params.senderEmail,
          wkdOptions: params.wkdOptions,
          overrideSenderKey: params.overrideSenderKey,
        });

  return {
    decrypted: false,
    mode:
      verifyResult.status === "unsigned"
        ? "unsigned_plaintext"
        : "signed_plaintext",
    verification: verifyResult,
  };
}
