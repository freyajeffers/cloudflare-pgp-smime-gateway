import * as openpgp from "openpgp";
import {
  detectInlineSigned,
  extractMultipartSignedParts,
} from "./mime.js";
import type { SignatureVerificationResult } from "./types.js";
import { discoverPublicKeyViaWkd, type WkdLookupOptions } from "./wkd.js";

/**
 * Loads an ASCII-armored OpenPGP private key and decrypts it if a passphrase is provided.
 */
export async function loadPrivateKey(
  armoredKey: string,
  passphrase?: string,
): Promise<openpgp.PrivateKey> {
  const privateKey = await openpgp.readPrivateKey({ armoredKey });
  if (privateKey.isDecrypted()) {
    return privateKey;
  }
  if (!passphrase) {
    throw new Error("PGP_PRIVATE_KEY is encrypted but PGP_PRIVATE_KEY_PASSPHRASE is not set");
  }
  return openpgp.decryptKey({ privateKey, passphrase });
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
 * Verifies an inbound email's PGP signature (supports RFC 3156 `multipart/signed`
 * and inline cleartext `-----BEGIN PGP SIGNED MESSAGE-----`) using WKD key discovery.
 */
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

  // Discover sender's public key via WKD unless explicitly supplied
  let verificationKey = params.overrideSenderKey;
  let wkdMethod: string | undefined;

  if (!verificationKey) {
    const wkdResult = await discoverPublicKeyViaWkd(
      params.senderEmail,
      params.wkdOptions,
    );
    if (wkdResult.status !== "found" || !wkdResult.publicKeyBytes) {
      return {
        status: "no_key",
        signerEmail: params.senderEmail,
        detail: wkdResult.error ?? "Sender public key not found via WKD",
      };
    }
    verificationKey = await openpgp.readKey({
      binaryKey: wkdResult.publicKeyBytes,
    });
    wkdMethod = wkdResult.method;
  }

  try {
    if (multipartParts) {
      const signature = await openpgp.readSignature({
        armoredSignature: multipartParts.signatureArmored,
      });

      // Verify binary-safe bytes first; if a sender signed text-canonicalized LF/CRLF,
      // try binary mode first (exact RFC 3156 bytes), then text fallback if needed.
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
          detail: verifyErr instanceof Error ? verifyErr.message : String(verifyErr),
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
        detail: verifyErr instanceof Error ? verifyErr.message : String(verifyErr),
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
