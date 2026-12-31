import type { OutboundAttachmentInput } from "./types.js";

const encoder = new TextEncoder();
const decoderAscii = new TextDecoder("latin1");

export const CRLF = encoder.encode("\r\n");
export const CRLF_CRLF = encoder.encode("\r\n\r\n");

/**
 * Concatenates multiple Uint8Arrays into a single contiguous Uint8Array.
 */
export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Finds the first index of `needle` inside `haystack` starting at `startOffset`, or -1.
 */
export function indexOfBytes(
  haystack: Uint8Array,
  needle: Uint8Array,
  startOffset = 0,
): number {
  if (needle.byteLength === 0) return startOffset;
  const maxStart = haystack.byteLength - needle.byteLength;
  for (let i = Math.max(0, startOffset); i <= maxStart; i++) {
    let match = true;
    for (let j = 0; j < needle.byteLength; j++) {
      if (haystack[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return i;
  }
  return -1;
}

/**
 * Wraps a Uint8Array in a ReadableStream<Uint8Array> for binary-safe EmailMessage transmission.
 */
export function bytesToReadableStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

/**
 * Reads a ReadableStream into a single Uint8Array (binary-safe, single-use stream).
 */
export async function streamToBytes(
  stream: ReadableStream<Uint8Array>,
): Promise<Uint8Array> {
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}

/**
 * Splits a raw RFC 5322 email Uint8Array into header bytes and untouched body bytes
 * without UTF-8 decoding the body (preserves arbitrary 8bit/binary MIME payloads).
 */
export function splitRawEmailBytes(raw: Uint8Array): {
  headerBytes: Uint8Array;
  bodyBytes: Uint8Array;
  separator: "\r\n\r\n" | "\n\n" | null;
} {
  const crlfIdx = indexOfBytes(raw, CRLF_CRLF);
  const lfIdx = indexOfBytes(raw, new Uint8Array([0x0a, 0x0a]));

  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
    return {
      headerBytes: raw.subarray(0, crlfIdx),
      bodyBytes: raw.subarray(crlfIdx + 4),
      separator: "\r\n\r\n",
    };
  }
  if (lfIdx !== -1) {
    return {
      headerBytes: raw.subarray(0, lfIdx),
      bodyBytes: raw.subarray(lfIdx + 2),
      separator: "\n\n",
    };
  }

  return {
    headerBytes: raw,
    bodyBytes: new Uint8Array(0),
    separator: null,
  };
}

/**
 * Sanitizes a single-line header value to prevent CRLF header injection.
 */
export function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim();
}

/**
 * Unfolds RFC 5322 header lines from raw header bytes (headers are ASCII/latin1).
 */
export function unfoldHeaders(headerBytes: Uint8Array): string[] {
  const headerText = decoderAscii.decode(headerBytes).replace(/\r?\n/g, "\r\n");
  const lines = headerText.split("\r\n");
  const unfolded: string[] = [];

  for (const line of lines) {
    if (/^[ \t]/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += "\r\n" + line;
    } else if (line.length > 0) {
      unfolded.push(line);
    }
  }
  return unfolded;
}

/**
 * Reads a single header value (case-insensitive) from raw header bytes.
 */
export function getHeaderValue(
  headerBytes: Uint8Array,
  headerName: string,
): string | null {
  const target = `${headerName.toLowerCase()}:`;
  for (const line of unfoldHeaders(headerBytes)) {
    if (line.toLowerCase().startsWith(target)) {
      return line.slice(target.length).replace(/\r?\n[ \t]+/g, " ").trim();
    }
  }
  return null;
}

/**
 * Extracts MIME-entity headers from the raw header block and concatenates them
 * with untouched raw body bytes so 8bit attachments survive bit-for-bit intact.
 */
export function buildInnerMimeEntityBytes(
  headerBytes: Uint8Array,
  bodyBytes: Uint8Array,
  extraHeaders: string[] = [],
): Uint8Array {
  const unfolded = unfoldHeaders(headerBytes);
  const keepPrefixes = [
    "content-type:",
    "content-transfer-encoding:",
    "content-disposition:",
    "content-id:",
    "content-description:",
    "content-language:",
  ];

  const kept = unfolded.filter((line) => {
    const lower = line.toLowerCase();
    return keepPrefixes.some((prefix) => lower.startsWith(prefix));
  });

  if (!kept.some((line) => line.toLowerCase().startsWith("content-type:"))) {
    kept.unshift('Content-Type: text/plain; charset="utf-8"');
  }

  for (const h of extraHeaders) {
    kept.push(h);
  }

  const headerPrefix = encoder.encode(`${kept.join("\r\n")}\r\n\r\n`);
  return concatBytes(headerPrefix, bodyBytes);
}

/**
 * Strips Protected Headers (Subject/From/To/Date/Message-ID) from a decrypted inner MIME entity
 * so they are not duplicated when wrapped with outer RFC 5322 headers, while keeping all MIME
 * entity headers and untouched 8bit body bytes. Also returns the restored Subject if found.
 */
export function normalizeDecryptedMimeEntity(decryptedBytes: Uint8Array): {
  mimeEntityBytes: Uint8Array;
  restoredSubject?: string;
} {
  const { headerBytes, bodyBytes, separator } = splitRawEmailBytes(decryptedBytes);
  if (!separator) {
    // Plain body with no MIME headers
    const prefix = encoder.encode(
      'Content-Type: text/plain; charset="utf-8"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n',
    );
    return { mimeEntityBytes: concatBytes(prefix, decryptedBytes) };
  }

  const unfolded = unfoldHeaders(headerBytes);
  const looksLikeHeaders = unfolded.some((line) =>
    /^[a-zA-Z0-9-]+:\s*/.test(line),
  );
  if (!looksLikeHeaders) {
    const prefix = encoder.encode(
      'Content-Type: text/plain; charset="utf-8"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n',
    );
    return { mimeEntityBytes: concatBytes(prefix, decryptedBytes) };
  }

  const restoredSubject = getHeaderValue(headerBytes, "subject") ?? undefined;
  const mimeEntityBytes = buildInnerMimeEntityBytes(headerBytes, bodyBytes);
  return { mimeEntityBytes, restoredSubject };
}

const BEGIN_PGP_MESSAGE_BYTES = encoder.encode("-----BEGIN PGP MESSAGE-----");
const END_PGP_MESSAGE_BYTES = encoder.encode("-----END PGP MESSAGE-----");
const BEGIN_PGP_SIGNED_BYTES = encoder.encode("-----BEGIN PGP SIGNED MESSAGE-----");

/**
 * Detects whether an incoming message is PGP/MIME or inline PGP encrypted
 * using binary-safe byte scanning.
 */
export function detectEncryptedKind(
  contentType: string,
  bodyBytes: Uint8Array,
): "pgpmime" | "inline" | null {
  const ctLower = contentType.toLowerCase();
  if (
    ctLower.includes("multipart/encrypted") &&
    ctLower.includes("application/pgp-encrypted")
  ) {
    return "pgpmime";
  }
  const preview = bodyBytes.subarray(0, Math.min(bodyBytes.byteLength, 16384));
  if (indexOfBytes(preview, BEGIN_PGP_MESSAGE_BYTES) !== -1) {
    return "inline";
  }
  return null;
}

/**
 * Detects whether a raw body contains an inline PGP cleartext-signed block.
 */
export function detectInlineSigned(bodyBytes: Uint8Array): boolean {
  const preview = bodyBytes.subarray(0, Math.min(bodyBytes.byteLength, 8192));
  return indexOfBytes(preview, BEGIN_PGP_SIGNED_BYTES) !== -1;
}

/**
 * Extracts the `boundary` parameter from a multipart Content-Type header.
 */
export function extractMimeBoundary(contentType: string): string | null {
  const quoted = contentType.match(/boundary\s*=\s*"([^"]+)"/i);
  if (quoted) return quoted[1];
  const unquoted = contentType.match(/boundary\s*=\s*([^\s;]+)/i);
  return unquoted ? unquoted[1] : null;
}

/**
 * Binary-safe extractor for RFC 3156 `multipart/encrypted; protocol="application/pgp-encrypted"`.
 * Returns Part 2's ASCII-armored ciphertext string or raw binary OpenPGP bytes.
 */
export function extractMultipartEncryptedPayload(
  contentType: string,
  bodyBytes: Uint8Array,
): { armored?: string; binary?: Uint8Array } | null {
  const ctLower = contentType.toLowerCase();
  if (
    !ctLower.includes("multipart/encrypted") ||
    !ctLower.includes("application/pgp-encrypted")
  ) {
    return null;
  }

  const boundary = extractMimeBoundary(contentType);
  if (!boundary) return null;

  const delimBytes = encoder.encode(`--${boundary}`);
  const firstIdx = indexOfBytes(bodyBytes, delimBytes, 0);
  if (firstIdx === -1) return null;

  const secondIdx = indexOfBytes(
    bodyBytes,
    delimBytes,
    firstIdx + delimBytes.byteLength,
  );
  if (secondIdx === -1) return null;

  let part2Start = secondIdx + delimBytes.byteLength;
  if (bodyBytes[part2Start] === 0x0d && bodyBytes[part2Start + 1] === 0x0a) {
    part2Start += 2;
  } else if (bodyBytes[part2Start] === 0x0a) {
    part2Start += 1;
  } else {
    return null;
  }

  const closeDelimBytes = encoder.encode(`--${boundary}--`);
  const closeIdx = indexOfBytes(bodyBytes, closeDelimBytes, part2Start);
  if (closeIdx === -1) return null;

  let part2End = closeIdx;
  if (
    part2End >= 2 &&
    bodyBytes[part2End - 2] === 0x0d &&
    bodyBytes[part2End - 1] === 0x0a
  ) {
    part2End -= 2;
  } else if (part2End >= 1 && bodyBytes[part2End - 1] === 0x0a) {
    part2End -= 1;
  }

  const part2Raw = bodyBytes.subarray(part2Start, part2End);
  const { bodyBytes: cipherBytes } = splitRawEmailBytes(part2Raw);

  if (indexOfBytes(cipherBytes, BEGIN_PGP_MESSAGE_BYTES) !== -1) {
    const startIdx = indexOfBytes(cipherBytes, BEGIN_PGP_MESSAGE_BYTES);
    const endIdx = indexOfBytes(cipherBytes, END_PGP_MESSAGE_BYTES, startIdx);
    if (endIdx !== -1) {
      const block = cipherBytes.subarray(
        startIdx,
        endIdx + END_PGP_MESSAGE_BYTES.byteLength,
      );
      return { armored: decoderAscii.decode(block).trim() };
    }
  }

  return cipherBytes.byteLength > 0 ? { binary: cipherBytes } : null;
}

/**
 * Extracts an inline ASCII-armored `-----BEGIN PGP MESSAGE-----` block from raw body bytes.
 */
export function extractInlinePgpMessage(bodyBytes: Uint8Array): string | null {
  const startIdx = indexOfBytes(bodyBytes, BEGIN_PGP_MESSAGE_BYTES);
  if (startIdx === -1) return null;
  const endIdx = indexOfBytes(bodyBytes, END_PGP_MESSAGE_BYTES, startIdx);
  if (endIdx === -1) return null;
  return decoderAscii
    .decode(
      bodyBytes.subarray(startIdx, endIdx + END_PGP_MESSAGE_BYTES.byteLength),
    )
    .trim();
}

/**
 * Binary-safe extractor for RFC 3156 `multipart/signed; protocol="application/pgp-signature"`.
 * Returns Part 1's exact raw bytes (for detached signature verification) and Part 2's armored signature.
 */
export function extractMultipartSignedParts(
  contentType: string,
  bodyBytes: Uint8Array,
): { signedEntityBytes: Uint8Array; signatureArmored: string } | null {
  const ctLower = contentType.toLowerCase();
  if (
    !ctLower.includes("multipart/signed") ||
    !ctLower.includes("application/pgp-signature")
  ) {
    return null;
  }

  const boundary = extractMimeBoundary(contentType);
  if (!boundary) return null;

  const delimBytes = encoder.encode(`--${boundary}`);
  const firstIdx = indexOfBytes(bodyBytes, delimBytes, 0);
  if (firstIdx === -1) return null;

  let part1Start = firstIdx + delimBytes.byteLength;
  if (bodyBytes[part1Start] === 0x0d && bodyBytes[part1Start + 1] === 0x0a) {
    part1Start += 2;
  } else if (bodyBytes[part1Start] === 0x0a) {
    part1Start += 1;
  } else {
    return null;
  }

  const secondIdx = indexOfBytes(bodyBytes, delimBytes, part1Start);
  if (secondIdx === -1) return null;

  let part1End = secondIdx;
  if (
    part1End >= 2 &&
    bodyBytes[part1End - 2] === 0x0d &&
    bodyBytes[part1End - 1] === 0x0a
  ) {
    part1End -= 2;
  } else if (part1End >= 1 && bodyBytes[part1End - 1] === 0x0a) {
    part1End -= 1;
  }

  const signedEntityBytes = bodyBytes.subarray(part1Start, part1End);

  let part2Start = secondIdx + delimBytes.byteLength;
  if (bodyBytes[part2Start] === 0x0d && bodyBytes[part2Start + 1] === 0x0a) {
    part2Start += 2;
  } else if (bodyBytes[part2Start] === 0x0a) {
    part2Start += 1;
  } else {
    return null;
  }

  const closeDelimBytes = encoder.encode(`--${boundary}--`);
  const closeIdx = indexOfBytes(bodyBytes, closeDelimBytes, part2Start);
  if (closeIdx === -1) return null;

  const part2Raw = bodyBytes.subarray(part2Start, closeIdx);
  const { bodyBytes: sigBodyBytes } = splitRawEmailBytes(part2Raw);
  const signatureArmored = decoderAscii.decode(sigBodyBytes).trim();

  if (!signatureArmored.includes("-----BEGIN PGP SIGNATURE-----")) {
    return null;
  }

  return { signedEntityBytes, signatureArmored };
}

/**
 * Generates a unique RFC 5322 Message-ID on the relay domain.
 */
export function generateMessageId(domain: string): string {
  const cleanDomain = sanitizeHeaderValue(domain) || "localhost";
  const randomPart = crypto.randomUUID().replace(/-/g, "");
  return `<${Date.now()}.${randomPart}@${cleanDomain}>`;
}

/**
 * Formats a DMARC-safe From header referencing the original sender via the relay address.
 */
export function buildRelayFromHeader(
  originalFrom: string,
  relayAddress: string,
): string {
  const clean = sanitizeHeaderValue(originalFrom);
  const displayMatch = clean.match(/^"?([^"<]+?)"?\s*<[^>]+>/);
  const label = displayMatch
    ? `${displayMatch[1].trim()} (via PGP Relay)`
    : `${clean.replace(/[<>"]/g, "")} (via PGP Relay)`;
  const escapedLabel = label.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escapedLabel}" <${relayAddress}>`;
}

/**
 * Builds an RFC 3156 `multipart/signed; protocol="application/pgp-signature"` MIME entity
 * (binary-safe: embeds `signedEntityBytes` verbatim without UTF-8 re-encoding).
 */
export function buildMultipartSignedEntityBytes(params: {
  signedEntityBytes: Uint8Array;
  armoredSignature: string;
  micalg?: string;
}): { boundary: string; contentType: string; entityBytes: Uint8Array } {
  const boundary = `pgp_sig_${crypto.randomUUID().replace(/-/g, "")}`;
  const micalg = params.micalg ?? "pgp-sha256";
  const contentType = `multipart/signed; micalg=${micalg}; protocol="application/pgp-signature"; boundary="${boundary}"`;

  const sigNormalized = params.armoredSignature
    .replace(/\r?\n/g, "\r\n")
    .trimEnd();

  const prefix = encoder.encode(
    `Content-Type: ${contentType}\r\n\r\n--${boundary}\r\n`,
  );
  const suffix = encoder.encode(
    [
      "",
      `--${boundary}`,
      'Content-Type: application/pgp-signature; name="signature.asc"',
      "Content-Description: OpenPGP digital signature",
      'Content-Disposition: attachment; filename="signature.asc"',
      "",
      sigNormalized,
      `--${boundary}--`,
      "",
    ].join("\r\n"),
  );

  return {
    boundary,
    contentType,
    entityBytes: concatBytes(prefix, params.signedEntityBytes, suffix),
  };
}

/**
 * Wraps an already-constructed MIME entity (headers + body) with top-level RFC 5322
 * envelope headers (used for signed-only outbound mail and decrypted plaintext inbound mail).
 */
export function wrapEntityWithRfc5322Headers(params: {
  fromHeader: string;
  toHeader: string;
  replyToHeader?: string;
  subjectHeader: string;
  dateHeader: string;
  messageIdHeader: string;
  inReplyTo?: string | null;
  references?: string | null;
  extraHeaders?: Record<string, string>;
  mimeEntityBytes: Uint8Array;
}): Uint8Array {
  const headers: string[] = [
    `From: ${sanitizeHeaderValue(params.fromHeader)}`,
    `To: ${sanitizeHeaderValue(params.toHeader)}`,
    `Subject: ${sanitizeHeaderValue(params.subjectHeader)}`,
    `Date: ${sanitizeHeaderValue(params.dateHeader)}`,
    `Message-ID: ${sanitizeHeaderValue(params.messageIdHeader)}`,
    `MIME-Version: 1.0`,
  ];

  if (params.replyToHeader) {
    headers.push(`Reply-To: ${sanitizeHeaderValue(params.replyToHeader)}`);
  }
  if (params.inReplyTo) {
    headers.push(`In-Reply-To: ${sanitizeHeaderValue(params.inReplyTo)}`);
  }
  if (params.references) {
    headers.push(`References: ${sanitizeHeaderValue(params.references)}`);
  }
  if (params.extraHeaders) {
    for (const [k, v] of Object.entries(params.extraHeaders)) {
      headers.push(`${sanitizeHeaderValue(k)}: ${sanitizeHeaderValue(v)}`);
    }
  }

  return concatBytes(
    encoder.encode(`${headers.join("\r\n")}\r\n`),
    params.mimeEntityBytes,
  );
}

/**
 * Wraps ASCII-armored PGP ciphertext in a complete RFC 3156 `multipart/encrypted` email.
 */
export function buildMultipartEncryptedEmailBytes(params: {
  fromHeader: string;
  toHeader: string;
  replyToHeader?: string;
  subjectHeader: string;
  dateHeader: string;
  messageIdHeader: string;
  inReplyTo?: string | null;
  references?: string | null;
  extraHeaders?: Record<string, string>;
  armoredCiphertext: string;
}): Uint8Array {
  const boundary = `pgp_enc_${crypto.randomUUID().replace(/-/g, "")}`;
  const headers: string[] = [
    `From: ${sanitizeHeaderValue(params.fromHeader)}`,
    `To: ${sanitizeHeaderValue(params.toHeader)}`,
    `Subject: ${sanitizeHeaderValue(params.subjectHeader)}`,
    `Date: ${sanitizeHeaderValue(params.dateHeader)}`,
    `Message-ID: ${sanitizeHeaderValue(params.messageIdHeader)}`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`,
  ];

  if (params.replyToHeader) {
    headers.push(`Reply-To: ${sanitizeHeaderValue(params.replyToHeader)}`);
  }
  if (params.inReplyTo) {
    headers.push(`In-Reply-To: ${sanitizeHeaderValue(params.inReplyTo)}`);
  }
  if (params.references) {
    headers.push(`References: ${sanitizeHeaderValue(params.references)}`);
  }
  if (params.extraHeaders) {
    for (const [k, v] of Object.entries(params.extraHeaders)) {
      headers.push(`${sanitizeHeaderValue(k)}: ${sanitizeHeaderValue(v)}`);
    }
  }

  const normalizedCiphertext = params.armoredCiphertext
    .replace(/\r?\n/g, "\r\n")
    .trimEnd();

  const fullText = [
    headers.join("\r\n"),
    "",
    "This is an OpenPGP/MIME encrypted message (RFC 3156).",
    `--${boundary}`,
    "Content-Type: application/pgp-encrypted",
    "Content-Description: PGP/MIME version identification",
    "",
    "Version: 1",
    "",
    `--${boundary}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    "Content-Description: OpenPGP encrypted message",
    'Content-Disposition: inline; filename="encrypted.asc"',
    "",
    normalizedCiphertext,
    "",
    `--${boundary}--`,
    "",
  ].join("\r\n");

  return encoder.encode(fullText);
}

/**
 * Decodes standard Base64 into a Uint8Array (binary-safe).
 */
export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const binaryStr = atob(clean);
  const out = new Uint8Array(binaryStr.length);
  for (let i = 0; i < binaryStr.length; i++) {
    out[i] = binaryStr.charCodeAt(i);
  }
  return out;
}

/**
 * Encodes a Uint8Array to standard Base64 chunk-safely (no stack overflow on large payloads).
 */
export function bytesToBase64(bytes: Uint8Array): string {
  let binaryStr = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    binaryStr += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binaryStr);
}

/**
 * Wraps Base64 string at 76 characters per line per RFC 2045.
 */
function wrapBase6476(b64: string): string {
  const clean = b64.replace(/\s+/g, "");
  const lines: string[] = [];
  for (let i = 0; i < clean.length; i += 76) {
    lines.push(clean.slice(i, i + 76));
  }
  return lines.join("\r\n");
}

/**
 * Builds a structured MIME entity (text, html, and/or attachments) as a Uint8Array
 * for outbound POST /send requests.
 */
export function buildStructuredMimeEntityBytes(params: {
  text?: string;
  html?: string;
  attachments?: OutboundAttachmentInput[];
  protectedHeaders?: string[];
}): Uint8Array {
  const extraHeaderPrefix =
    params.protectedHeaders && params.protectedHeaders.length > 0
      ? `${params.protectedHeaders.join("\r\n")}\r\n`
      : "";

  const hasAttachments = Boolean(params.attachments && params.attachments.length > 0);
  const hasBothTextAndHtml = Boolean(params.text && params.html);

  let bodyPart: string;
  if (hasBothTextAndHtml) {
    const altBoundary = `alt_${crypto.randomUUID().replace(/-/g, "")}`;
    bodyPart = [
      `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
      "",
      `--${altBoundary}`,
      'Content-Type: text/plain; charset="utf-8"',
      "Content-Transfer-Encoding: 8bit",
      "",
      (params.text ?? "").replace(/\r?\n/g, "\r\n"),
      `--${altBoundary}`,
      'Content-Type: text/html; charset="utf-8"',
      "Content-Transfer-Encoding: 8bit",
      "",
      (params.html ?? "").replace(/\r?\n/g, "\r\n"),
      `--${altBoundary}--`,
      "",
    ].join("\r\n");
  } else if (params.html) {
    bodyPart = [
      'Content-Type: text/html; charset="utf-8"',
      "Content-Transfer-Encoding: 8bit",
      "",
      params.html.replace(/\r?\n/g, "\r\n"),
      "",
    ].join("\r\n");
  } else {
    bodyPart = [
      'Content-Type: text/plain; charset="utf-8"',
      "Content-Transfer-Encoding: 8bit",
      "",
      (params.text ?? "").replace(/\r?\n/g, "\r\n"),
      "",
    ].join("\r\n");
  }

  if (!hasAttachments) {
    return encoder.encode(extraHeaderPrefix + bodyPart);
  }

  const mixedBoundary = `mix_${crypto.randomUUID().replace(/-/g, "")}`;
  const parts: string[] = [
    `${extraHeaderPrefix}Content-Type: multipart/mixed; boundary="${mixedBoundary}"`,
    "",
    `--${mixedBoundary}`,
    bodyPart.trimEnd(),
  ];

  for (const att of params.attachments ?? []) {
    const safeName = sanitizeHeaderValue(att.filename).replace(/"/g, "'");
    const safeType = sanitizeHeaderValue(att.contentType) || "application/octet-stream";
    const disposition = att.disposition === "inline" ? "inline" : "attachment";
    parts.push(
      `--${mixedBoundary}`,
      `Content-Type: ${safeType}; name="${safeName}"`,
      `Content-Disposition: ${disposition}; filename="${safeName}"`,
      "Content-Transfer-Encoding: base64",
      "",
      wrapBase6476(att.contentBase64),
    );
  }

  parts.push(`--${mixedBoundary}--`, "");
  return encoder.encode(parts.join("\r\n"));
}
