import type {
  OutboundAttachmentInput,
  SignatureVerificationResult,
} from "./types.js";

const encoder = new TextEncoder();
const decoderAscii = new TextDecoder("latin1");
const decoderUtf8 = new TextDecoder("utf-8", { fatal: false });

export const CRLF = encoder.encode("\r\n");
const CRLF_STR = "\r\n";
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
 * Wraps a Uint8Array in a ReadableStream<Uint8Array> for binary-safe streaming.
 */
export function bytesToReadableStream(
  bytes: Uint8Array,
): ReadableStream<Uint8Array> {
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
  return value.replace(/[\r\n]+/g, " ").replace(/[\x00-\x1f\x7f]+/g, "").trim();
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
      return line
        .slice(target.length)
        .replace(/\r?\n[ \t]+/g, " ")
        .trim();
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

/**
 * Encodes an external sender email into an outbound gateway subaddress so hitting
 * Reply in Apple Mail / iCloud Mail automatically routes back through the Worker:
 *   alice@example.com -> out+alice=example.com@pgp.example.com
 */
export function encodeOutboundReplyAddress(
  externalEmail: string,
  relayDomain: string,
): string {
  const clean = sanitizeHeaderValue(externalEmail);
  const angleMatch = clean.match(/<([^<>\s]+@[^<>\s]+)>/);
  const bare = (angleMatch ? angleMatch[1] : clean).toLowerCase();
  const atIdx = bare.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === bare.length - 1) {
    return `out@${relayDomain.toLowerCase()}`;
  }
  const local = bare.slice(0, atIdx).replace(/=/g, "_eq_");
  const domain = bare.slice(atIdx + 1);
  return `out+${local}=${domain}@${relayDomain.toLowerCase()}`;
}

/**
 * Formats a From or Reply-To header carrying the original sender's display name
 * paired with a gateway address on the verified relay domain.
 */
export function buildRewrittenSenderHeader(
  originalFrom: string,
  gatewayAddress: string,
  suffix = "",
): string {
  const clean = sanitizeHeaderValue(originalFrom);
  const displayMatch = clean.match(/^"?([^"<]+?)"?\s*<[^>]+>/);
  const baseName = displayMatch
    ? displayMatch[1].trim()
    : clean.replace(/[<>"]/g, "");
  const label = suffix ? `${baseName} ${suffix}` : baseName;
  const escapedLabel = label.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escapedLabel}" <${gatewayAddress}>`;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatFingerprintShort(fp?: string): string {
  if (!fp) return "N/A";
  const clean = fp.replace(/\s+/g, "").toUpperCase();
  if (clean.length >= 16) {
    return `${clean.slice(0, 4)} ${clean.slice(4, 8)} ... ${clean.slice(-8, -4)} ${clean.slice(-4)}`;
  }
  return clean;
}

/**
 * Decodes RFC 2047 encoded-words (`=?charset?B|Q?...?=`) in Subject / From display names,
 * unfolding CRLF+LWSP continuations and collapsing whitespace between adjacent encoded-words.
 */
export function decodeRfc2047(raw: string): string {
  if (!raw || !raw.includes("=?")) return raw;
  const unfolded = raw.replace(/\r?\n([ \t]+)/g, " ");
  // Collapse whitespace strictly between adjacent encoded-words per RFC 2047 Section 6.2
  const collapsed = unfolded.replace(/(\?=)[ \t]+(=\?)/g, "$1$2");
  return collapsed.replace(
    /=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=/g,
    (_match, charsetRaw: string, encodingRaw: string, payload: string) => {
      const encoding = encodingRaw.toUpperCase();
      let bytes: Uint8Array;
      try {
        if (encoding === "B") {
          bytes = base64ToBytes(payload);
        } else {
          // Q-encoding: '_' represents 0x20 space
          const out: number[] = [];
          for (let i = 0; i < payload.length; i++) {
            const ch = payload[i];
            if (ch === "_") {
              out.push(0x20);
            } else if (
              ch === "=" &&
              i + 2 < payload.length &&
              /^[0-9a-fA-F]{2}$/.test(payload.slice(i + 1, i + 3))
            ) {
              out.push(Number.parseInt(payload.slice(i + 1, i + 3), 16));
              i += 2;
            } else {
              out.push(payload.charCodeAt(i) & 0xff);
            }
          }
          bytes = new Uint8Array(out);
        }
        const charset = charsetRaw.toLowerCase();
        const dec = new TextDecoder(
          charset === "utf8" ? "utf-8" : charset,
          { fatal: false },
        );
        return dec.decode(bytes);
      } catch {
        return _match;
      }
    },
  );
}

/**
 * Encodes non-ASCII header display text using RFC 2047 UTF-8 Base64 encoded-words
 * chunked on Unicode codepoint boundaries to stay <= 75 chars per token.
 * Leaves pure printable ASCII untouched.
 */
export function encodeRfc2047Header(text: string): string {
  const clean = text.replace(/[\r\n]+/g, " ").trim();
  if (!clean || /^[\x20-\x7e]+$/.test(clean)) return clean;

  const prefix = "=?UTF-8?B?";
  const suffix = "?=";
  // Max raw UTF-8 bytes per encoded-word so prefix + base64 + suffix <= 75 chars:
  // (75 - 12) = 63 base64 chars -> 60 chars = 45 raw bytes
  const maxRawBytes = 42;
  const words: string[] = [];
  let currentChars = "";
  let currentByteLen = 0;

  for (const cp of clean) {
    const cpBytes = encoder.encode(cp);
    if (currentByteLen + cpBytes.byteLength > maxRawBytes && currentChars.length > 0) {
      words.push(`${prefix}${bytesToBase64(encoder.encode(currentChars))}${suffix}`);
      currentChars = cp;
      currentByteLen = cpBytes.byteLength;
    } else {
      currentChars += cp;
      currentByteLen += cpBytes.byteLength;
    }
  }
  if (currentChars.length > 0) {
    words.push(`${prefix}${bytesToBase64(encoder.encode(currentChars))}${suffix}`);
  }
  return words.join(" ");
}

/**
 * Decodes RFC 2045 Section 6.7 quoted-printable bytes into raw bytes,
 * stripping soft line breaks (`=[ \t]*\r?\n`) and decoding `=XX` hex octets.
 */
export function decodeQuotedPrintableBytes(raw: Uint8Array): Uint8Array {
  const out: number[] = [];
  let i = 0;
  const isHex = (b: number) =>
    (b >= 0x30 && b <= 0x39) ||
    (b >= 0x41 && b <= 0x46) ||
    (b >= 0x61 && b <= 0x66);
  const hexVal = (b: number) =>
    b >= 0x30 && b <= 0x39
      ? b - 0x30
      : b >= 0x41 && b <= 0x46
        ? b - 0x41 + 10
        : b - 0x61 + 10;

  while (i < raw.byteLength) {
    const b = raw[i];
    if (b === 0x3d /* '=' */) {
      // Check soft line break: '=' followed by optional spaces/tabs then CRLF or LF
      let j = i + 1;
      while (j < raw.byteLength && (raw[j] === 0x20 || raw[j] === 0x09)) {
        j++;
      }
      if (j < raw.byteLength && raw[j] === 0x0d && raw[j + 1] === 0x0a) {
        i = j + 2;
        continue;
      }
      if (j < raw.byteLength && raw[j] === 0x0a) {
        i = j + 1;
        continue;
      }
      // Check '=XX' hex octet
      if (i + 2 < raw.byteLength && isHex(raw[i + 1]) && isHex(raw[i + 2])) {
        out.push((hexVal(raw[i + 1]) << 4) | hexVal(raw[i + 2]));
        i += 3;
        continue;
      }
    }
    out.push(b);
    i++;
  }
  return new Uint8Array(out);
}

/**
 * Encodes a UTF-8 string into RFC 2045 quoted-printable with 76-char soft line breaks.
 */
export function encodeQuotedPrintable(text: string): string {
  const bytes = encoder.encode(text);
  let out = "";
  let lineLen = 0;

  const appendToken = (tok: string) => {
    if (lineLen + tok.length > 75) {
      out += "=\r\n";
      lineLen = 0;
    }
    out += tok;
    lineLen += tok.length;
  };

  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i];
    if (b === 0x0d && bytes[i + 1] === 0x0a) {
      out += "\r\n";
      lineLen = 0;
      i++;
      continue;
    }
    if (b === 0x0a) {
      out += "\r\n";
      lineLen = 0;
      continue;
    }
    const isTrailingSpace =
      (b === 0x20 || b === 0x09) &&
      (i + 1 === bytes.byteLength || bytes[i + 1] === 0x0d || bytes[i + 1] === 0x0a);
    if (
      !isTrailingSpace &&
      ((b >= 33 && b <= 60) || (b >= 62 && b <= 126) || b === 0x20 || b === 0x09)
    ) {
      appendToken(String.fromCharCode(b));
    } else {
      appendToken(`=${b.toString(16).toUpperCase().padStart(2, "0")}`);
    }
  }
  return out;
}

/**
 * Formats a plaintext and HTML verification banner suitable for Apple Mail / iCloud Mail
 * (dark-mode safe + TOFU key-change drift warnings).
 */
export function formatVerificationBanners(info: {
  decrypted: boolean;
  verification: SignatureVerificationResult;
}): { textBanner: string; htmlBanner: string } {
  const { decrypted, verification } = info;
  const isSmime = Boolean(verification.wkdMethod?.startsWith("smime") || verification.wkdMethod === "dane_smimea");
  const protoTag = isSmime ? "S/MIME" : "PGP";
  const modeLabel = decrypted ? `Decrypted by ${protoTag} Gateway` : "Plaintext Inbound";
  const signer = verification.signerEmail || "unknown";
  const fp = formatFingerprintShort(verification.fingerprint);
  const methodLabels: Record<string, string> = {
    advanced: "WKD (advanced)",
    direct: "WKD (direct)",
    kv_cache: "KV cache",
    kv_override: "KV pinned key",
    dane: "DANE OPENPGPKEY (DNSSEC)",
    keys_openpgp_org: "keys.openpgp.org (VKS)",
    mailvelope: "Mailvelope Key Server",
    proton_hkp: "Proton Key API (HKP)",
    ubuntu_hkp: "Ubuntu Keyserver (HKP)",
    autocrypt_cache: "Autocrypt (TOFU cache)",
    smime_ca_verified: "S/MIME X.509 (CA-verified)",
    smime_cms_tofu: "S/MIME X.509 (CMS TOFU)",
    smime_cms: "S/MIME CMS",
    smime_kv_cache: "S/MIME KV cert cache",
    dane_smimea: "DANE SMIMEA (DNSSEC)",
    override: "Explicit override",
  };
  const wkd = verification.wkdMethod
    ? methodLabels[verification.wkdMethod] || verification.wkdMethod
    : "Key Discovery";

  let badge: string;
  let accentColor: string;
  let bgColor: string;
  let borderColor: string;

  const hasTofuDrift = Boolean(verification.tofuDrift);

  if (hasTofuDrift && verification.status === "valid") {
    badge = `WARNING: ${protoTag} KEY CHANGED (TOFU DRIFT)`;
    accentColor = "#b45309";
    bgColor = "rgba(217, 119, 6, 0.14)";
    borderColor = "rgba(217, 119, 6, 0.55)";
  } else {
    switch (verification.status) {
      case "valid":
        badge = `${protoTag} SIGNATURE VERIFIED`;
        accentColor = "#15803d";
        bgColor = "rgba(22, 163, 74, 0.13)";
        borderColor = "rgba(22, 163, 74, 0.45)";
        break;
      case "invalid":
        badge = `WARNING: INVALID ${protoTag} SIGNATURE`;
        accentColor = "#b91c1c";
        bgColor = "rgba(220, 38, 38, 0.14)";
        borderColor = "rgba(220, 38, 38, 0.50)";
        break;
      case "no_key":
        badge = `${protoTag} SIGNED (SENDER KEY NOT FOUND)`;
        accentColor = "#b45309";
        bgColor = "rgba(217, 119, 6, 0.14)";
        borderColor = "rgba(217, 119, 6, 0.45)";
        break;
      case "error":
        badge = `${protoTag} VERIFICATION ERROR`;
        accentColor = "#b91c1c";
        bgColor = "rgba(220, 38, 38, 0.14)";
        borderColor = "rgba(220, 38, 38, 0.50)";
        break;
      default:
        badge = decrypted ? `${protoTag} DECRYPTED (UNSIGNED)` : "UNSIGNED EMAIL";
        accentColor = "#1d4ed8";
        bgColor = "rgba(37, 99, 235, 0.12)";
        borderColor = "rgba(37, 99, 235, 0.40)";
        break;
    }
  }

  const metaParts = [modeLabel, `Sender: ${signer}`];
  if (verification.fingerprint) {
    metaParts.push(`Key: ${fp}`);
  }
  if (verification.tofuDrift) {
    metaParts.push(
      `Previous Key: ${formatFingerprintShort(verification.tofuDrift.previousFingerprint)} (seen ${verification.tofuDrift.previousSeenAt.slice(0, 10)})`,
    );
  }
  if (verification.wkdMethod) {
    metaParts.push(`Source: ${wkd}`);
  }
  if (verification.detail && verification.status !== "valid") {
    metaParts.push(`Note: ${verification.detail}`);
  }

  const textBanner = `[${badge}]\r\n${metaParts.join(" | ")}\r\n------------------------------------------------------------\r\n\r\n`;

  const htmlBanner = `<div data-pgp-gateway-banner="1" class="pgp-gw-banner" style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;font-size:12px;line-height:1.45;padding:10px 12px;margin:0 0 14px 0;border-radius:6px;border:1px solid ${borderColor};background-color:${bgColor};color:inherit;"><strong style="color:${accentColor};">${escapeHtml(badge)}</strong><br/><span style="opacity:0.9;">${escapeHtml(metaParts.join(" • "))}</span></div>`;

  return { textBanner, htmlBanner };
}

/**
 * Injects a visible verification banner into a single text/plain or text/html MIME part
 * while leaving binary/attachment parts and non-7bit/8bit transfer encodings untouched
 * (or safely decoding/re-encoding base64 text parts).
 */
function getCharsetDecoder(contentTypeRaw: string): {
  charset: string;
  decoder: TextDecoder;
} {
  const charsetMatch = contentTypeRaw.match(/charset\s*=\s*"?([^";\s]+)"?/i);
  const charset = charsetMatch?.[1] || "utf-8";
  try {
    return { charset, decoder: new TextDecoder(charset, { fatal: false }) };
  } catch {
    return { charset, decoder: new TextDecoder("utf-8", { fatal: false }) };
  }
}

function updateCharsetHeaderToUtf8(
  headerBytes: Uint8Array,
  originalCharset: string,
): Uint8Array {
  const lower = originalCharset.toLowerCase();
  if (lower === "utf-8" || lower === "utf8" || lower === "us-ascii" || lower === "ascii") {
    return headerBytes;
  }
  const updatedHeaders = decoderAscii
    .decode(headerBytes)
    .replace(/charset\s*=\s*"?[^";\s]+"?/i, 'charset="utf-8"');
  return encoder.encode(updatedHeaders);
}

function injectBannerIntoLeafPart(
  partBytes: Uint8Array,
  banners: { textBanner: string; htmlBanner: string },
): { bytes: Uint8Array; injected: boolean } {
  const { headerBytes, bodyBytes, separator } = splitRawEmailBytes(partBytes);
  if (!separator) return { bytes: partBytes, injected: false };

  const contentTypeRaw = getHeaderValue(headerBytes, "content-type") || "text/plain";
  const contentType = contentTypeRaw.toLowerCase();
  const cte = (getHeaderValue(headerBytes, "content-transfer-encoding") || "7bit")
    .trim()
    .toLowerCase();
  const disposition = (getHeaderValue(headerBytes, "content-disposition") || "").toLowerCase();

  // Never touch attachments or non-text binary parts
  if (disposition.startsWith("attachment")) {
    return { bytes: partBytes, injected: false };
  }
  const isPlain = contentType.startsWith("text/plain");
  const isHtml = contentType.startsWith("text/html");
  if (!isPlain && !isHtml) {
    return { bytes: partBytes, injected: false };
  }

  const sepBytes = encoder.encode(separator);
  const { charset, decoder: partDecoder } = getCharsetDecoder(contentTypeRaw);
  const outHeaderBytes = updateCharsetHeaderToUtf8(headerBytes, charset);

  if (cte === "base64") {
    try {
      const decodedBytes = base64ToBytes(decoderAscii.decode(bodyBytes));
      const decodedText = partDecoder.decode(decodedBytes);
      const updatedText = isPlain
        ? banners.textBanner + decodedText
        : insertHtmlBanner(decodedText, banners.htmlBanner);
      const reencoded = wrapBase6476(bytesToBase64(encoder.encode(updatedText)));
      return {
        bytes: concatBytes(outHeaderBytes, sepBytes, encoder.encode(`${reencoded}\r\n`)),
        injected: true,
      };
    } catch {
      return { bytes: partBytes, injected: false };
    }
  }

  if (cte === "quoted-printable") {
    try {
      const decodedBytes = decodeQuotedPrintableBytes(bodyBytes);
      const decodedText = partDecoder.decode(decodedBytes);
      const updatedText = isPlain
        ? banners.textBanner + decodedText
        : insertHtmlBanner(decodedText, banners.htmlBanner);
      const reencodedQp = encodeQuotedPrintable(updatedText);
      return {
        bytes: concatBytes(outHeaderBytes, sepBytes, encoder.encode(reencodedQp)),
        injected: true,
      };
    } catch {
      return { bytes: partBytes, injected: false };
    }
  }

  if (cte !== "7bit" && cte !== "8bit" && cte !== "binary") {
    return { bytes: partBytes, injected: false };
  }

  if (isPlain) {
    const plainText = partDecoder.decode(bodyBytes);
    return {
      bytes: concatBytes(
        outHeaderBytes,
        sepBytes,
        encoder.encode(banners.textBanner + plainText),
      ),
      injected: true,
    };
  }

  // text/html
  const htmlText = partDecoder.decode(bodyBytes);
  const updatedHtml = insertHtmlBanner(htmlText, banners.htmlBanner);
  return {
    bytes: concatBytes(outHeaderBytes, sepBytes, encoder.encode(updatedHtml)),
    injected: true,
  };
}

function insertHtmlBanner(html: string, htmlBanner: string): string {
  // anti-spoofing: neutralize any attacker-supplied data-pgp-gateway-banner markers in inbound HTML
  let sanitized = html.replace(/\bdata-pgp-gateway-banner\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, 'data-pgp-untrusted="1"');
  // Opt into Apple Mail dark-mode color-scheme support if <head> exists and meta is absent
  if (/<head\b[^>]*>/i.test(sanitized) && !/name=["']color-scheme["']/i.test(sanitized)) {
    sanitized = sanitized.replace(
      /(<head\b[^>]*>)/i,
      '$1\r\n<meta name="color-scheme" content="light dark"/><meta name="supported-color-schemes" content="light dark"/>',
    );
  }
  const bodyTagMatch = sanitized.match(/<body\b[^>]*>/i);
  if (bodyTagMatch && bodyTagMatch.index !== undefined) {
    const insertAt = bodyTagMatch.index + bodyTagMatch[0].length;
    return `${sanitized.slice(0, insertAt)}\r\n${htmlBanner}\r\n${sanitized.slice(insertAt)}`;
  }
  return `${htmlBanner}\r\n${sanitized}`;
}

/**
 * Binary-safe MIME walker that injects the PGP/WKD verification banner into `text/plain`
 * and `text/html` parts of a MIME entity (including nested `multipart/mixed` and
 * `multipart/alternative`) while leaving every binary/8bit attachment part untouched byte-for-byte.
 */
export function injectVerificationBannerBytes(
  mimeEntityBytes: Uint8Array,
  info: { decrypted: boolean; verification: SignatureVerificationResult },
): Uint8Array {
  const banners = formatVerificationBanners(info);
  return walkAndInjectBanner(mimeEntityBytes, banners, 0);
}

function walkAndInjectBanner(
  entityBytes: Uint8Array,
  banners: { textBanner: string; htmlBanner: string },
  depth: number,
): Uint8Array {
  if (depth > 4) return entityBytes;

  const { headerBytes, bodyBytes, separator } = splitRawEmailBytes(entityBytes);
  if (!separator) return entityBytes;

  const contentType = getHeaderValue(headerBytes, "content-type") || "text/plain";
  const ctLower = contentType.toLowerCase();

  if (
    ctLower.startsWith("multipart/alternative") ||
    ctLower.startsWith("multipart/mixed") ||
    ctLower.startsWith("multipart/related")
  ) {
    const boundary = extractMimeBoundary(contentType);
    if (!boundary) return entityBytes;

    const delimBytes = encoder.encode(`--${boundary}`);
    const closeDelimBytes = encoder.encode(`--${boundary}--`);

    const segments: Uint8Array[] = [];
    let cursor = 0;
    let firstDelim = indexOfBytes(bodyBytes, delimBytes, 0);
    if (firstDelim === -1) return entityBytes;

    // Preamble before first boundary
    segments.push(bodyBytes.subarray(0, firstDelim));
    cursor = firstDelim;

    let injectedPlain = false;
    let injectedHtml = false;

    while (cursor < bodyBytes.byteLength) {
      // Check if we hit closing boundary `--boundary--`
      if (
        indexOfBytes(bodyBytes, closeDelimBytes, cursor) === cursor
      ) {
        segments.push(bodyBytes.subarray(cursor));
        break;
      }

      // Copy opening `--boundary` + newline
      let partStart = cursor + delimBytes.byteLength;
      if (bodyBytes[partStart] === 0x0d && bodyBytes[partStart + 1] === 0x0a) {
        partStart += 2;
      } else if (bodyBytes[partStart] === 0x0a) {
        partStart += 1;
      } else {
        segments.push(bodyBytes.subarray(cursor));
        break;
      }
      segments.push(bodyBytes.subarray(cursor, partStart));

      const nextDelim = indexOfBytes(bodyBytes, delimBytes, partStart);
      if (nextDelim === -1) {
        segments.push(bodyBytes.subarray(partStart));
        break;
      }

      // Preserve trailing CRLF/LF belonging to the next boundary delimiter
      let partEnd = nextDelim;
      if (
        partEnd >= 2 &&
        bodyBytes[partEnd - 2] === 0x0d &&
        bodyBytes[partEnd - 1] === 0x0a
      ) {
        partEnd -= 2;
      } else if (partEnd >= 1 && bodyBytes[partEnd - 1] === 0x0a) {
        partEnd -= 1;
      }

      const partBytes = bodyBytes.subarray(partStart, partEnd);
      const trailingDelimNewline = bodyBytes.subarray(partEnd, nextDelim);

      const partSplit = splitRawEmailBytes(partBytes);
      const partCt = (
        partSplit.separator
          ? getHeaderValue(partSplit.headerBytes, "content-type") || "text/plain"
          : ""
      ).toLowerCase();

      // RFC 2387 multipart/related: if `start` parameter is set, only mutate the matching root part
      const isRelated = ctLower.startsWith("multipart/related");
      const relatedStartMatch = isRelated
        ? contentType.match(/\bstart\s*=\s*(?:"([^"]+)"|([^;\s]+))/i)
        : null;
      const relatedStartCid = (relatedStartMatch?.[1] || relatedStartMatch?.[2] || "")
        .trim()
        .replace(/^<|>$/g, "")
        .toLowerCase();
      const partCid = (
        partSplit.separator
          ? getHeaderValue(partSplit.headerBytes, "content-id") || ""
          : ""
      )
        .trim()
        .replace(/^<|>$/g, "")
        .toLowerCase();
      const allowPartMutation =
        !isRelated || !relatedStartCid || partCid === relatedStartCid;

      let updatedPart = partBytes;
      if (
        allowPartMutation &&
        (partCt.startsWith("multipart/alternative") ||
          partCt.startsWith("multipart/related") ||
          partCt.startsWith("multipart/mixed"))
      ) {
        updatedPart = walkAndInjectBanner(partBytes, banners, depth + 1);
      } else if (allowPartMutation && partCt.startsWith("text/plain") && !injectedPlain) {
        const res = injectBannerIntoLeafPart(partBytes, banners);
        updatedPart = res.bytes;
        injectedPlain = res.injected;
      } else if (allowPartMutation && partCt.startsWith("text/html") && !injectedHtml) {
        const res = injectBannerIntoLeafPart(partBytes, banners);
        updatedPart = res.bytes;
        injectedHtml = res.injected;
      }

      segments.push(updatedPart, trailingDelimNewline);
      cursor = nextDelim;
    }

    return concatBytes(headerBytes, encoder.encode(separator), ...segments);
  }

  return injectBannerIntoLeafPart(entityBytes, banners).bytes;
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
  return buildRewrittenSenderHeader(originalFrom, relayAddress, "(via PGP Relay)");
}

/**
 * Builds an RFC 3156 `multipart/signed; protocol="application/pgp-signature"` MIME entity.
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
 * Wraps an already-constructed MIME entity (headers + body) with top-level RFC 5322 headers.
 */
export function wrapEntityWithRfc5322Headers(params: {
  fromHeader: string;
  toHeader: string;
  ccHeader?: string | null;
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
    ...(params.ccHeader ? [`Cc: ${sanitizeHeaderValue(params.ccHeader)}`] : []),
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
      const cleanName = sanitizeHeaderValue(k);
      const isFoldedRfc5322 =
        cleanName.toLowerCase() === "autocrypt" &&
        v.includes("\r\n ") &&
        !/\r?\n[^ \t]/.test(v);
      const safeVal = isFoldedRfc5322
        ? v.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+/g, "")
        : sanitizeHeaderValue(v);
      headers.push(`${cleanName}: ${safeVal}`);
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
  ccHeader?: string | null;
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
    ...(params.ccHeader ? [`Cc: ${sanitizeHeaderValue(params.ccHeader)}`] : []),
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
      const cleanName = sanitizeHeaderValue(k);
      const isFoldedRfc5322 =
        cleanName.toLowerCase() === "autocrypt" &&
        v.includes("\r\n ") &&
        !/\r?\n[^ \t]/.test(v);
      const safeVal = isFoldedRfc5322
        ? v.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+/g, "")
        : sanitizeHeaderValue(v);
      headers.push(`${cleanName}: ${safeVal}`);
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
 * Encodes a Uint8Array to standard Base64 chunk-safely.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  let binaryStr = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    binaryStr += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binaryStr);
}

export function wrapBase64Lines(b64: string, width = 76): string {
  const clean = b64.replace(/\s+/g, "");
  const step = Math.max(1, width);
  const lines: string[] = [];
  for (let i = 0; i < clean.length; i += step) {
    lines.push(clean.slice(i, i + step));
  }
  return lines.join("\r\n");
}

function wrapBase6476(b64: string): string {
  return wrapBase64Lines(b64, 76);
}

/**
 * Builds a structured MIME entity (text, html, and/or attachments) as a Uint8Array.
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
    const rawCleanName = sanitizeHeaderValue(att.filename).replace(/"/g, "'");
    const hasNonAscii = /[^\x20-\x7e]/.test(rawCleanName);
    const asciiFallback = rawCleanName.replace(/[^\x20-\x7e]/g, "_") || "attachment";
    const rfc2231Encoded = hasNonAscii
      ? `; filename*=UTF-8''${encodeURIComponent(rawCleanName)}`
      : "";
    const safeType = sanitizeHeaderValue(att.contentType) || "application/octet-stream";
    const disposition = att.disposition === "inline" ? "inline" : "attachment";
    parts.push(
      `--${mixedBoundary}`,
      `Content-Type: ${safeType}; name="${asciiFallback}"`,
      `Content-Disposition: ${disposition}; filename="${asciiFallback}"${rfc2231Encoded}`,
      "Content-Transfer-Encoding: base64",
      "",
      wrapBase6476(att.contentBase64),
    );
  }

  parts.push(`--${mixedBoundary}--`, "");
  return encoder.encode(parts.join("\r\n"));
}

/**
 * Extracts a bare email address from a first-line `To:` directive value
 * (e.g. `alice@example.com` or `Alice Smith <alice@example.com>`).
 */
function extractEmailFromDirectiveValue(raw: string): string | null {
  const trimmed = raw.trim();
  const angleMatch = trimmed.match(/<([^<>\s]+@[^<>\s]+)>/);
  const candidate = (angleMatch ? angleMatch[1] : trimmed).trim();
  if (/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(candidate)) {
    return candidate.toLowerCase();
  }
  return null;
}

function stripFirstLineToFromPlainText(text: string): {
  targetTo: string;
  cleanedText: string;
} | null {
  // Match optional leading blank lines followed by `To: <address>` on the first content line
  const match = text.match(/^(?:[ \t]*\r?\n)*[ \t]*to[ \t]*:[ \t]*([^\r\n]+)(?:\r?\n|$)/i);
  if (!match) return null;
  const targetTo = extractEmailFromDirectiveValue(match[1]);
  if (!targetTo) return null;

  let rest = text.slice(match[0].length);
  // Strip one immediately following blank separator line if present
  rest = rest.replace(/^[ \t]*\r?\n/, "");
  return { targetTo, cleanedText: rest };
}

function stripFirstLineToFromHtml(html: string, expectedEmail?: string): {
  targetTo: string;
  cleanedHtml: string;
} | null {
  // Handle Apple Mail / iOS Mail HTML formats:
  //   <div>To: <a href="mailto:alice@example.com">alice@example.com</a></div>
  //   <p>To: alice@example.com</p>
  //   To: alice@example.com<br>
  const leadingWrapper = String.raw`^(?:\s|<!--[\s\S]*?-->|<!DOCTYPE[^>]*>|<\/?(?:html|head|meta|title|style|body)\b[^>]*>)*`;
  const patterns = [
    new RegExp(
      `${leadingWrapper}(<(div|p)[^>]*>\\s*to\\s*:\\s*(?:<a\\b[^>]*>)?([^<]+)(?:<\\/a>)?\\s*(?:<br\\s*\\/?>)?\\s*<\\/\\2>\\s*(?:<(div|p)[^>]*>\\s*(?:<br\\s*\\/?>|&nbsp;|\\s)*<\\/\\4>\\s*)?)`,
      "i",
    ),
    new RegExp(
      `${leadingWrapper}(to\\s*:\\s*(?:<a\\b[^>]*>)?([^<\\r\\n]+)(?:<\\/a>)?\\s*(?:<br\\s*\\/?>\\s*){1,2})`,
      "i",
    ),
  ];

  for (let i = 0; i < patterns.length; i++) {
    const m = html.match(patterns[i]);
    if (!m) continue;
    const directiveSlice = m[1];
    const rawAddr = (i === 0 ? m[3] : m[2] ?? "")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .trim();
    const targetTo = extractEmailFromDirectiveValue(rawAddr);
    if (!targetTo) continue;
    if (expectedEmail && targetTo !== expectedEmail.toLowerCase()) continue;
    const cutStart = m[0].length - directiveSlice.length;
    const cleanedHtml = html.slice(0, cutStart) + html.slice(m[0].length);
    return { targetTo, cleanedHtml };
  }
  return null;
}

function processLeafPartForToDirective(
  partBytes: Uint8Array,
  expectedEmail?: string,
): { targetTo?: string; bytes: Uint8Array; stripped: boolean } {
  const split = splitRawEmailBytes(partBytes);
  const hasHeaders = Boolean(split.separator);
  const ctRaw = hasHeaders
    ? getHeaderValue(split.headerBytes, "content-type") || "text/plain"
    : "text/plain";
  const ct = ctRaw.toLowerCase();
  const cte = (
    hasHeaders
      ? getHeaderValue(split.headerBytes, "content-transfer-encoding") || "7bit"
      : "7bit"
  )
    .trim()
    .toLowerCase();
  const disp = (
    hasHeaders
      ? getHeaderValue(split.headerBytes, "content-disposition") || ""
      : ""
  ).toLowerCase();

  if (disp.startsWith("attachment")) {
    return { bytes: partBytes, stripped: false };
  }
  const isPlain = ct.startsWith("text/plain");
  const isHtml = ct.startsWith("text/html");
  if (!isPlain && !isHtml) {
    return { bytes: partBytes, stripped: false };
  }

  const { charset, decoder: partDecoder } = getCharsetDecoder(ctRaw);
  let bodyUtf8: string;
  let wasBase64 = false;
  let wasQp = false;
  if (cte === "base64") {
    wasBase64 = true;
    try {
      const decodedBytes = base64ToBytes(decoderAscii.decode(split.bodyBytes));
      bodyUtf8 = partDecoder.decode(decodedBytes);
    } catch {
      return { bytes: partBytes, stripped: false };
    }
  } else if (cte === "quoted-printable") {
    wasQp = true;
    bodyUtf8 = partDecoder.decode(decodeQuotedPrintableBytes(split.bodyBytes));
  } else if (cte === "7bit" || cte === "8bit" || cte === "binary") {
    bodyUtf8 = partDecoder.decode(split.bodyBytes);
  } else {
    return { bytes: partBytes, stripped: false };
  }

  let targetTo: string | undefined;
  let updatedText: string | undefined;

  if (isPlain) {
    const res = stripFirstLineToFromPlainText(bodyUtf8);
    if (!res) return { bytes: partBytes, stripped: false };
    if (expectedEmail && res.targetTo !== expectedEmail.toLowerCase()) {
      return { bytes: partBytes, stripped: false };
    }
    targetTo = res.targetTo;
    updatedText = res.cleanedText;
  } else if (isHtml) {
    const res = stripFirstLineToFromHtml(bodyUtf8, expectedEmail);
    if (!res) return { bytes: partBytes, stripped: false };
    targetTo = res.targetTo;
    updatedText = res.cleanedHtml;
  }

  if (!targetTo || updatedText === undefined) {
    return { bytes: partBytes, stripped: false };
  }

  const newBodyBytes = wasBase64
    ? encoder.encode(wrapBase6476(bytesToBase64(encoder.encode(updatedText))))
    : wasQp
      ? encoder.encode(encodeQuotedPrintable(updatedText))
      : encoder.encode(updatedText);

  if (!hasHeaders) {
    return { targetTo, bytes: newBodyBytes, stripped: true };
  }
  const outHeaderBytes = updateCharsetHeaderToUtf8(split.headerBytes, charset);
  return {
    targetTo,
    bytes: concatBytes(outHeaderBytes, encoder.encode(split.separator ?? "\r\n\r\n"), newBodyBytes),
    stripped: true,
  };
}

/**
 * Binary-safe extractor and stripper for first-line `To: recipient@domain` directives
 * used with `send@pgp.example.com` (and `out@`).
 * Strips the directive cleanly from both `text/plain` and `text/html` parts while leaving
 * binary/8bit attachments completely untouched.
 */
export function extractAndStripFirstLineToDirective(
  entityBytes: Uint8Array,
  depth = 0,
): { targetTo: string; cleanedEntityBytes: Uint8Array } | null {
  if (depth > 4) return null;
  const split = splitRawEmailBytes(entityBytes);
  if (!split.separator) {
    const leaf = processLeafPartForToDirective(entityBytes);
    return leaf.targetTo
      ? { targetTo: leaf.targetTo, cleanedEntityBytes: leaf.bytes }
      : null;
  }

  const ct = getHeaderValue(split.headerBytes, "content-type") || "text/plain";
  const ctLower = ct.toLowerCase();

  if (ctLower.startsWith("multipart/")) {
    const boundary = extractMimeBoundary(ct);
    if (!boundary) return null;

    const { bodyBytes } = split;
    const delim = encoder.encode(`--${boundary}`);
    const firstDelim = indexOfBytes(bodyBytes, delim, 0);
    if (firstDelim === -1) return null;

    // Pass 1: locate parts, extract targetTo from text/plain (or text/html), and strip both
    const rawSegments: Array<{
      prefix?: Uint8Array;
      partBytes?: Uint8Array;
      trailing?: Uint8Array;
      partCt?: string;
    }> = [];
    rawSegments.push({ prefix: bodyBytes.subarray(0, firstDelim) });

    let cursor = firstDelim;
    while (cursor < bodyBytes.byteLength) {
      let lineEnd = cursor + delim.byteLength;
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x2d &&
        bodyBytes[lineEnd + 1] === 0x2d
      ) {
        rawSegments.push({ prefix: bodyBytes.subarray(cursor) });
        break;
      }
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x0d &&
        bodyBytes[lineEnd + 1] === 0x0a
      ) {
        lineEnd += 2;
      } else if (
        lineEnd < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x0a
      ) {
        lineEnd += 1;
      }
      rawSegments.push({ prefix: bodyBytes.subarray(cursor, lineEnd) });

      const partStart = lineEnd;
      const nextDelim = indexOfBytes(bodyBytes, delim, partStart);
      if (nextDelim === -1) {
        rawSegments.push({ prefix: bodyBytes.subarray(partStart) });
        break;
      }

      let partEnd = nextDelim;
      if (
        partEnd >= 2 &&
        bodyBytes[partEnd - 2] === 0x0d &&
        bodyBytes[partEnd - 1] === 0x0a
      ) {
        partEnd -= 2;
      } else if (partEnd >= 1 && bodyBytes[partEnd - 1] === 0x0a) {
        partEnd -= 1;
      }

      const partBytes = bodyBytes.subarray(partStart, partEnd);
      const trailing = bodyBytes.subarray(partEnd, nextDelim);
      const partSplit = splitRawEmailBytes(partBytes);
      const partCt = (
        partSplit.separator
          ? getHeaderValue(partSplit.headerBytes, "content-type") || "text/plain"
          : ""
      ).toLowerCase();

      rawSegments.push({ partBytes, trailing, partCt });
      cursor = nextDelim;
    }

    let foundTarget: string | null = null;
    const outChunks: Uint8Array[] = [];

    for (const seg of rawSegments) {
      if (seg.prefix) {
        outChunks.push(seg.prefix);
        continue;
      }
      if (!seg.partBytes) continue;
      let updated = seg.partBytes;
      const pCt = seg.partCt || "";
      if (
        pCt.startsWith("multipart/alternative") ||
        pCt.startsWith("multipart/related") ||
        pCt.startsWith("multipart/mixed")
      ) {
        const nested = extractAndStripFirstLineToDirective(seg.partBytes, depth + 1);
        if (nested) {
          foundTarget = foundTarget ?? nested.targetTo;
          updated = nested.cleanedEntityBytes;
        }
      } else if (pCt.startsWith("text/plain") || pCt.startsWith("text/html")) {
        const res = processLeafPartForToDirective(
          seg.partBytes,
          foundTarget ?? undefined,
        );
        if (res.stripped && res.targetTo) {
          foundTarget = foundTarget ?? res.targetTo;
          updated = res.bytes;
        }
      }
      outChunks.push(updated);
      if (seg.trailing) outChunks.push(seg.trailing);
    }

    if (!foundTarget) return null;
    return {
      targetTo: foundTarget,
      cleanedEntityBytes: concatBytes(
        split.headerBytes,
        encoder.encode(split.separator ?? "\r\n\r\n"),
        ...outChunks,
      ),
    };
  }

  const leaf = processLeafPartForToDirective(entityBytes);
  return leaf.targetTo
    ? { targetTo: leaf.targetTo, cleanedEntityBytes: leaf.bytes }
    : null;
}

export interface ComposeDirectivesResult {
  to: string[];
  cc: string[];
  protocol?: "pgp" | "smime" | "auto";
  cleanedEntityBytes: Uint8Array;
}

function parseDirectiveAddressList(raw: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(/[,;]/)) {
    const email = extractEmailFromDirectiveValue(part);
    if (email && !seen.has(email)) {
      seen.add(email);
      out.push(email);
    }
  }
  return out;
}

function stripComposeDirectivesFromPlainText(text: string): {
  to: string[];
  cc: string[];
  protocol?: "pgp" | "smime" | "auto";
  cleanedText: string;
} | null {
  const lines = text.split(/\r?\n/);
  let idx = 0;
  // Skip leading blank lines
  while (idx < lines.length && lines[idx].trim() === "") {
    idx++;
  }

  const to: string[] = [];
  const cc: string[] = [];
  let protocol: "pgp" | "smime" | "auto" | undefined;
  let matchedAny = false;

  while (idx < lines.length) {
    const line = lines[idx];
    const m = line.match(/^[ \t]*(to|cc|protocol)[ \t]*:[ \t]*(.+)$/i);
    if (!m) break;
    const key = m[1].toLowerCase();
    const val = m[2].trim();

    if (key === "to") {
      const addrs = parseDirectiveAddressList(val);
      if (addrs.length === 0) break;
      for (const a of addrs) if (!to.includes(a)) to.push(a);
      matchedAny = true;
      idx++;
    } else if (key === "cc") {
      const addrs = parseDirectiveAddressList(val);
      if (addrs.length === 0) break;
      for (const a of addrs) if (!cc.includes(a)) cc.push(a);
      matchedAny = true;
      idx++;
    } else if (key === "protocol") {
      const p = val.toLowerCase();
      if (p === "smime" || p === "s/mime") {
        protocol = "smime";
        matchedAny = true;
        idx++;
      } else if (p === "pgp" || p === "openpgp") {
        protocol = "pgp";
        matchedAny = true;
        idx++;
      } else if (p === "auto") {
        protocol = "auto";
        matchedAny = true;
        idx++;
      } else {
        break;
      }
    }
  }

  if (!matchedAny || to.length === 0) return null;

  // Strip one optional blank separator line after the directive block
  if (idx < lines.length && lines[idx].trim() === "") {
    idx++;
  }

  const newline = text.includes("\r\n") ? "\r\n" : "\n";
  return {
    to,
    cc,
    protocol,
    cleanedText: lines.slice(idx).join(newline),
  };
}

function stripComposeDirectivesFromHtml(html: string): {
  to: string[];
  cc: string[];
  protocol?: "pgp" | "smime" | "auto";
  cleanedHtml: string;
} | null {
  const to: string[] = [];
  const cc: string[] = [];
  let protocol: "pgp" | "smime" | "auto" | undefined;
  let working = html;
  let matchedAny = false;

  // Iteratively strip leading <div>/<p> or <br>-delimited To:, Cc:, Protocol: directive lines
  // (including Apple Mail's auto-linkified <a href="mailto:..."> tags)
  const leadingWrapper = String.raw`^(?:\s|<!--[\s\S]*?-->|<!DOCTYPE[^>]*>|<\/?(?:html|head|meta|title|style|body)\b[^>]*>)*`;
  const blockPattern = new RegExp(
    `${leadingWrapper}(<(div|p)[^>]*>\\s*(to|cc|protocol)\\s*:\\s*([\\s\\S]*?)\\s*(?:<br\\s*\\/?>)?\\s*<\\/\\2>\\s*)`,
    "i",
  );
  const inlinePattern = new RegExp(
    `${leadingWrapper}((to|cc|protocol)\\s*:\\s*([^<\\r\\n]*(?:<a\\b[^>]*>[^<]*<\\/a>[^<\\r\\n]*)*)(?:<br\\s*\\/?>\\s*))`,
    "i",
  );

  for (let pass = 0; pass < 8; pass++) {
    const bm = working.match(blockPattern);
    const im = !bm ? working.match(inlinePattern) : null;
    const m = bm || im;
    if (!m) break;

    const directiveSlice = m[1];
    const key = (bm ? m[3] : m[2]).toLowerCase();
    const rawHtmlVal = bm ? m[4] : m[3];
    const plainVal = rawHtmlVal
      .replace(/<[^>]+>/g, " ")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&nbsp;/gi, " ")
      .trim();

    let valid = false;
    if (key === "to") {
      const addrs = parseDirectiveAddressList(plainVal);
      if (addrs.length > 0) {
        for (const a of addrs) if (!to.includes(a)) to.push(a);
        valid = true;
      }
    } else if (key === "cc") {
      const addrs = parseDirectiveAddressList(plainVal);
      if (addrs.length > 0) {
        for (const a of addrs) if (!cc.includes(a)) cc.push(a);
        valid = true;
      }
    } else if (key === "protocol") {
      const p = plainVal.toLowerCase();
      if (p === "smime" || p === "s/mime") {
        protocol = "smime";
        valid = true;
      } else if (p === "pgp" || p === "openpgp") {
        protocol = "pgp";
        valid = true;
      } else if (p === "auto") {
        protocol = "auto";
        valid = true;
      }
    }

    if (!valid) break;
    matchedAny = true;
    const cutStart = m[0].length - directiveSlice.length;
    working = working.slice(0, cutStart) + working.slice(m[0].length);
  }

  if (!matchedAny || to.length === 0) return null;

  // Strip one trailing empty <div><br></div> or <p><br></p> separator only if leading
  const emptySepRe = new RegExp(
    `${leadingWrapper}(<(div|p)[^>]*>\\s*(?:<br\\s*\\/?>|&nbsp;|\\s)*<\\/\\2>\\s*)`,
    "i",
  );
  const sepMatch = working.match(emptySepRe);
  if (sepMatch) {
    const sepCutStart = sepMatch[0].length - sepMatch[1].length;
    working = working.slice(0, sepCutStart) + working.slice(sepMatch[0].length);
  }
  return { to, cc, protocol, cleanedHtml: working };
}

function processLeafPartForComposeDirectives(
  partBytes: Uint8Array,
): {
  to?: string[];
  cc?: string[];
  protocol?: "pgp" | "smime" | "auto";
  bytes: Uint8Array;
  stripped: boolean;
} {
  const split = splitRawEmailBytes(partBytes);
  const hasHeaders = Boolean(split.separator);
  const ctRaw = hasHeaders
    ? getHeaderValue(split.headerBytes, "content-type") || "text/plain"
    : "text/plain";
  const ct = ctRaw.toLowerCase();
  const cte = (
    hasHeaders
      ? getHeaderValue(split.headerBytes, "content-transfer-encoding") || "7bit"
      : "7bit"
  )
    .trim()
    .toLowerCase();
  const disp = (
    hasHeaders
      ? getHeaderValue(split.headerBytes, "content-disposition") || ""
      : ""
  ).toLowerCase();

  if (disp.startsWith("attachment")) {
    return { bytes: partBytes, stripped: false };
  }
  const isPlain = ct.startsWith("text/plain");
  const isHtml = ct.startsWith("text/html");
  if (!isPlain && !isHtml) {
    return { bytes: partBytes, stripped: false };
  }

  const { charset, decoder: partDecoder } = getCharsetDecoder(ctRaw);
  let bodyUtf8: string;
  let wasBase64 = false;
  let wasQp = false;
  if (cte === "base64") {
    wasBase64 = true;
    try {
      const decodedBytes = base64ToBytes(decoderAscii.decode(split.bodyBytes));
      bodyUtf8 = partDecoder.decode(decodedBytes);
    } catch {
      return { bytes: partBytes, stripped: false };
    }
  } else if (cte === "quoted-printable") {
    wasQp = true;
    const decodedBytes = decodeQuotedPrintableBytes(split.bodyBytes);
    bodyUtf8 = partDecoder.decode(decodedBytes);
  } else if (cte === "7bit" || cte === "8bit" || cte === "binary") {
    bodyUtf8 = partDecoder.decode(split.bodyBytes);
  } else {
    return { bytes: partBytes, stripped: false };
  }

  const parsed = isPlain
    ? stripComposeDirectivesFromPlainText(bodyUtf8)
    : stripComposeDirectivesFromHtml(bodyUtf8);
  if (!parsed) return { bytes: partBytes, stripped: false };

  let updatedText = isPlain
    ? (parsed as { cleanedText: string }).cleanedText
    : (parsed as { cleanedHtml: string }).cleanedHtml;

  // Strip echoed internal verification banner from quoted outbound reply HTML (balanced div parser)
  if (!isPlain && /data-pgp-gateway-banner\s*=\s*["']1["']/i.test(updatedText)) {
    updatedText = stripGatewayBannerDivsBalanced(updatedText);
  }

  const newBodyBytes = wasBase64
    ? encoder.encode(wrapBase6476(bytesToBase64(encoder.encode(updatedText))))
    : wasQp
      ? encoder.encode(encodeQuotedPrintable(updatedText))
      : encoder.encode(updatedText);

  const outHeaderBytes = hasHeaders
    ? updateCharsetHeaderToUtf8(split.headerBytes, charset)
    : split.headerBytes;

  return {
    to: parsed.to,
    cc: parsed.cc,
    protocol: parsed.protocol,
    bytes: hasHeaders
      ? concatBytes(outHeaderBytes, encoder.encode(split.separator ?? "\r\n\r\n"), newBodyBytes)
      : newBodyBytes,
    stripped: true,
  };
}

/**
 * Binary-safe extractor & stripper for multi-line compose directives on `send@pgp.example.com`:
 *   To: alice@example.com, bob@example.org
 *   Cc: carol@example.net
 *   Protocol: smime | pgp | auto
 * Strips all directive lines from both `text/plain` and Apple Mail `text/html` while leaving
 * binary/8bit attachments byte-for-byte untouched.
 */
export function extractAndStripComposeDirectives(
  entityBytes: Uint8Array,
  depth = 0,
): ComposeDirectivesResult | null {
  if (depth > 4) return null;
  const split = splitRawEmailBytes(entityBytes);
  if (!split.separator) {
    const leaf = processLeafPartForComposeDirectives(entityBytes);
    return leaf.stripped && leaf.to && leaf.to.length > 0
      ? {
          to: leaf.to,
          cc: leaf.cc ?? [],
          protocol: leaf.protocol,
          cleanedEntityBytes: leaf.bytes,
        }
      : null;
  }

  const ct = getHeaderValue(split.headerBytes, "content-type") || "text/plain";
  const ctLower = ct.toLowerCase();

  if (ctLower.startsWith("multipart/")) {
    const boundary = extractMimeBoundary(ct);
    if (!boundary) return null;

    const { bodyBytes } = split;
    const delim = encoder.encode(`--${boundary}`);
    const firstDelim = indexOfBytes(bodyBytes, delim, 0);
    if (firstDelim === -1) return null;

    const outChunks: Uint8Array[] = [bodyBytes.subarray(0, firstDelim)];
    let foundTo: string[] | null = null;
    let foundCc: string[] = [];
    let foundProtocol: "pgp" | "smime" | "auto" | undefined;

    let cursor = firstDelim;
    while (cursor < bodyBytes.byteLength) {
      let lineEnd = cursor + delim.byteLength;
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x2d &&
        bodyBytes[lineEnd + 1] === 0x2d
      ) {
        outChunks.push(bodyBytes.subarray(cursor));
        break;
      }
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x0d &&
        bodyBytes[lineEnd + 1] === 0x0a
      ) {
        lineEnd += 2;
      } else if (
        lineEnd < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x0a
      ) {
        lineEnd += 1;
      }
      outChunks.push(bodyBytes.subarray(cursor, lineEnd));

      const partStart = lineEnd;
      const nextDelim = indexOfBytes(bodyBytes, delim, partStart);
      if (nextDelim === -1) {
        outChunks.push(bodyBytes.subarray(partStart));
        break;
      }

      let partEnd = nextDelim;
      if (
        partEnd >= 2 &&
        bodyBytes[partEnd - 2] === 0x0d &&
        bodyBytes[partEnd - 1] === 0x0a
      ) {
        partEnd -= 2;
      } else if (partEnd >= 1 && bodyBytes[partEnd - 1] === 0x0a) {
        partEnd -= 1;
      }

      const partBytes = bodyBytes.subarray(partStart, partEnd);
      const trailing = bodyBytes.subarray(partEnd, nextDelim);
      const partSplit = splitRawEmailBytes(partBytes);
      const partCt = (
        partSplit.separator
          ? getHeaderValue(partSplit.headerBytes, "content-type") || "text/plain"
          : ""
      ).toLowerCase();

      let updated = partBytes;
      if (
        partCt.startsWith("multipart/alternative") ||
        partCt.startsWith("multipart/related") ||
        partCt.startsWith("multipart/mixed")
      ) {
        const nested = extractAndStripComposeDirectives(partBytes, depth + 1);
        if (nested) {
          foundTo = foundTo ?? nested.to;
          if (foundCc.length === 0 && nested.cc.length > 0) foundCc = nested.cc;
          foundProtocol = foundProtocol ?? nested.protocol;
          updated = nested.cleanedEntityBytes;
        }
      } else if (partCt.startsWith("text/plain") || partCt.startsWith("text/html")) {
        const res = processLeafPartForComposeDirectives(partBytes);
        if (res.stripped && res.to && res.to.length > 0) {
          foundTo = foundTo ?? res.to;
          if (foundCc.length === 0 && res.cc && res.cc.length > 0) {
            foundCc = res.cc;
          }
          foundProtocol = foundProtocol ?? res.protocol;
          updated = res.bytes;
        }
      }

      outChunks.push(updated, trailing);
      cursor = nextDelim;
    }

    if (!foundTo || foundTo.length === 0) return null;
    return {
      to: foundTo,
      cc: foundCc,
      protocol: foundProtocol,
      cleanedEntityBytes: concatBytes(
        split.headerBytes,
        encoder.encode(split.separator ?? "\r\n\r\n"),
        ...outChunks,
      ),
    };
  }

  const leaf = processLeafPartForComposeDirectives(entityBytes);
  return leaf.stripped && leaf.to && leaf.to.length > 0
    ? {
        to: leaf.to,
        cc: leaf.cc ?? [],
        protocol: leaf.protocol,
        cleanedEntityBytes: leaf.bytes,
      }
    : null;
}

/**
 * Injects RFC 9788 / Memory Hole protected headers (Subject, From, To, Autocrypt-Gossip)
 * into an existing binary-safe MIME entity and appends `; protected-headers="v1"` to
 * its top-level Content-Type header when `markProtectedHeadersV1` is true.
 * Preserves folding on unrelated headers and avoids duplicating single-value headers.
 */
export function injectProtectedHeadersIntoMimeEntity(
  entityBytes: Uint8Array,
  protectedHeaders: string[],
  markProtectedHeadersV1 = true,
): Uint8Array {
  if (protectedHeaders.length === 0) return entityBytes;
  const split = splitRawEmailBytes(entityBytes);
  if (!split.separator) {
    const prefix = encoder.encode(`${protectedHeaders.join(CRLF_STR)}${CRLF_STR}`);
    return concatBytes(prefix, entityBytes);
  }

  let headerText = decoderAscii.decode(split.headerBytes);
  if (markProtectedHeadersV1 && !/protected-headers\s*=/i.test(headerText)) {
    // Only unfold and append to the Content-Type header, preserving folding on all other headers
    headerText = headerText.replace(
      /(^|\r?\n)(content-type\s*:[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)/i,
      (_m, lead: string, ctBlock: string) => {
        const cleaned = ctBlock.replace(/;\s*$/, "");
        return `${lead}${cleaned}; protected-headers="v1"`;
      },
    );
  }

  const existingNames = new Set(
    headerText
      .split(/\r?\n/)
      .filter((l) => !/^[ \t]/.test(l))
      .map((l) => l.split(":")[0]?.trim().toLowerCase())
      .filter(Boolean),
  );
  const toPrepend = protectedHeaders.filter((h) => {
    const name = h.split(":")[0]?.trim().toLowerCase();
    if (name === "autocrypt-gossip") return true;
    return !existingNames.has(name);
  });

  if (toPrepend.length === 0 && headerText === decoderAscii.decode(split.headerBytes)) {
    return entityBytes;
  }

  const combinedHeaders =
    toPrepend.length > 0
      ? `${toPrepend.join(CRLF_STR)}${CRLF_STR}${headerText}`
      : headerText;

  return concatBytes(
    encoder.encode(combinedHeaders),
    encoder.encode(split.separator ?? "\r\n\r\n"),
    split.bodyBytes,
  );
}

/**
 * Removes all `<div ... data-pgp-gateway-banner="1" ...>...</div>` blocks using
 * balanced `<div>`/`</div>` tag depth counting so nested `<div>` elements never truncate removal.
 */
function stripGatewayBannerDivsBalanced(html: string): string {
  const openRe = /<div\b[^>]*data-pgp-gateway-banner\s*=\s*["']1["'][^>]*>/gi;
  let result = html;
  let guard = 0;
  while (guard++ < 20) {
    openRe.lastIndex = 0;
    const match = openRe.exec(result);
    if (!match) break;
    const startIdx = match.index;
    let cursor = startIdx + match[0].length;
    let depth = 1;
    const tagRe = /<\/?div\b[^>]*>/gi;
    tagRe.lastIndex = cursor;
    let endIdx = -1;
    let tagMatch: RegExpExecArray | null;
    while ((tagMatch = tagRe.exec(result)) !== null) {
      if (tagMatch[0].startsWith("</")) {
        depth -= 1;
        if (depth === 0) {
          endIdx = tagMatch.index + tagMatch[0].length;
          break;
        }
      } else if (!tagMatch[0].endsWith("/>")) {
        depth += 1;
      }
    }
    if (endIdx === -1) {
      // Unclosed div fallback: strip opening tag only
      result = result.slice(0, startIdx) + result.slice(cursor);
    } else {
      const trailingWs = result.slice(endIdx).match(/^\s*/)?.[0].length ?? 0;
      result = result.slice(0, startIdx) + result.slice(endIdx + trailingWs);
    }
  }
  return result;
}

/**
 * Recursively strips echoed internal verification banners (`data-pgp-gateway-banner="1"`
 * in HTML parts and `[PGP ...]` / `[S/MIME ...]` status blocks in plain text parts) from outbound
 * replies so internal TOFU/WKD diagnostic headers are never quoted back to external peers.
 */
export function stripEchoedVerificationBanner(
  entityBytes: Uint8Array,
  depth = 0,
): Uint8Array {
  if (depth > 5) return entityBytes;
  const split = splitRawEmailBytes(entityBytes);
  if (!split.separator) return entityBytes;

  const ctRaw = getHeaderValue(split.headerBytes, "content-type") || "text/plain";
  const ct = ctRaw.toLowerCase();
  const cte = (getHeaderValue(split.headerBytes, "content-transfer-encoding") || "7bit")
    .trim()
    .toLowerCase();
  const disp = (getHeaderValue(split.headerBytes, "content-disposition") || "").toLowerCase();

  if (disp.startsWith("attachment")) return entityBytes;

  if (ct.startsWith("multipart/")) {
    const boundary = extractMimeBoundary(ctRaw);
    if (!boundary) return entityBytes;

    const { bodyBytes } = split;
    const delim = encoder.encode(`--${boundary}`);
    const firstDelim = indexOfBytes(bodyBytes, delim, 0);
    if (firstDelim === -1) return entityBytes;

    const outChunks: Uint8Array[] = [bodyBytes.subarray(0, firstDelim)];
    let changed = false;
    let cursor = firstDelim;

    while (cursor < bodyBytes.byteLength) {
      let lineEnd = cursor + delim.byteLength;
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x2d &&
        bodyBytes[lineEnd + 1] === 0x2d
      ) {
        outChunks.push(bodyBytes.subarray(cursor));
        break;
      }
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x0d &&
        bodyBytes[lineEnd + 1] === 0x0a
      ) {
        lineEnd += 2;
      } else if (lineEnd < bodyBytes.byteLength && bodyBytes[lineEnd] === 0x0a) {
        lineEnd += 1;
      }
      outChunks.push(bodyBytes.subarray(cursor, lineEnd));

      const partStart = lineEnd;
      const nextDelim = indexOfBytes(bodyBytes, delim, partStart);
      if (nextDelim === -1) {
        outChunks.push(bodyBytes.subarray(partStart));
        break;
      }

      let partEnd = nextDelim;
      if (
        partEnd >= 2 &&
        bodyBytes[partEnd - 2] === 0x0d &&
        bodyBytes[partEnd - 1] === 0x0a
      ) {
        partEnd -= 2;
      } else if (partEnd >= 1 && bodyBytes[partEnd - 1] === 0x0a) {
        partEnd -= 1;
      }

      const partBytes = bodyBytes.subarray(partStart, partEnd);
      const trailing = bodyBytes.subarray(partEnd, nextDelim);
      const cleaned = stripEchoedVerificationBanner(partBytes, depth + 1);
      if (cleaned !== partBytes) changed = true;
      outChunks.push(cleaned, trailing);
      cursor = nextDelim;
    }

    if (!changed) return entityBytes;
    return concatBytes(
      split.headerBytes,
      encoder.encode(split.separator ?? "\r\n\r\n"),
      concatBytes(...outChunks),
    );
  }

  if (!ct.startsWith("text/html") && !ct.startsWith("text/plain")) {
    return entityBytes;
  }

  const charsetMatch = ctRaw.match(/charset\s*=\s*"?([^";\s]+)"?/i);
  const charset = charsetMatch?.[1] || "utf-8";
  let textDecoder: TextDecoder;
  try {
    textDecoder = new TextDecoder(charset, { fatal: false });
  } catch {
    textDecoder = new TextDecoder("utf-8", { fatal: false });
  }

  let bodyText: string;
  let wasBase64 = false;
  let wasQp = false;
  if (cte === "base64") {
    wasBase64 = true;
    try {
      bodyText = textDecoder.decode(base64ToBytes(decoderAscii.decode(split.bodyBytes)));
    } catch {
      return entityBytes;
    }
  } else if (cte === "quoted-printable") {
    wasQp = true;
    bodyText = textDecoder.decode(decodeQuotedPrintableBytes(split.bodyBytes));
  } else if (cte === "7bit" || cte === "8bit" || cte === "binary") {
    bodyText = textDecoder.decode(split.bodyBytes);
  } else {
    return entityBytes;
  }

  let updated = bodyText;
  if (ct.startsWith("text/html") && /data-pgp-gateway-banner\s*=\s*["']1["']/i.test(updated)) {
    updated = stripGatewayBannerDivsBalanced(updated);
  } else if (
    ct.startsWith("text/plain") &&
    /(?:Decrypted by (?:PGP|S\/MIME) Gateway|Plaintext Inbound|\[(?:PGP|S\/MIME|WARNING|UNSIGNED EMAIL)[^\]]*\])/i.test(updated)
  ) {
    // Matches exact formatVerificationBanners() output (including WARNING/UNSIGNED EMAIL and multi-level `> > ` quoting)
    updated = updated.replace(
      /^(?:[ \t]*>[ \t]*)*\[(?:PGP|S\/MIME|WARNING|UNSIGNED EMAIL)[^\]]+\]\r?\n(?:[ \t]*>[ \t]*)*(?:Decrypted by (?:PGP|S\/MIME) Gateway|Plaintext Inbound|WARNING:|UNSIGNED EMAIL)[^\r\n]*\r?\n(?:(?:[ \t]*>[ \t]*)*[^\r\n]*\r?\n){0,4}(?:[ \t]*>[ \t]*)*-{10,}\r?\n(?:(?:[ \t]*>[ \t]*)*\r?\n)?/gim,
      "",
    );
  }

  if (updated === bodyText) return entityBytes;

  const newBodyBytes = wasBase64
    ? encoder.encode(wrapBase6476(bytesToBase64(encoder.encode(updated))))
    : wasQp
      ? encoder.encode(encodeQuotedPrintable(updated))
      : encoder.encode(updated);

  // If original charset was non-UTF-8 and we re-encoded as UTF-8, update charset header
  let outHeaderBytes = split.headerBytes;
  if (charset.toLowerCase() !== "utf-8" && charset.toLowerCase() !== "us-ascii") {
    const updatedHeaders = decoderAscii
      .decode(split.headerBytes)
      .replace(/charset\s*=\s*"?[^";\s]+"?/i, 'charset="utf-8"');
    outHeaderBytes = encoder.encode(updatedHeaders);
  }

  return concatBytes(outHeaderBytes, encoder.encode(split.separator ?? "\r\n\r\n"), newBodyBytes);
}

/**
 * Recursively extracts all ASCII-armored OpenPGP public key blocks attached to inbound emails
 * (such as Proton Mail's default `application/pgp-keys` `.asc` attachment, including multi-key
 * keyrings and RFC 2231 `filename*=` parameters).
 */
export function extractAttachedPgpKeysFromMime(
  entityBytes: Uint8Array,
  depth = 0,
): string[] {
  if (depth > 5) return [];
  const split = splitRawEmailBytes(entityBytes);
  if (!split.separator) return [];

  const ctRaw = getHeaderValue(split.headerBytes, "content-type") || "";
  const ct = ctRaw.toLowerCase();
  const disp = (getHeaderValue(split.headerBytes, "content-disposition") || "").toLowerCase();
  const cte = (getHeaderValue(split.headerBytes, "content-transfer-encoding") || "7bit")
    .trim()
    .toLowerCase();

  if (ct.startsWith("message/rfc822")) {
    return extractAttachedPgpKeysFromMime(split.bodyBytes, depth + 1);
  }

  if (ct.startsWith("multipart/")) {
    const boundary = extractMimeBoundary(ctRaw);
    if (!boundary) return [];
    const { bodyBytes } = split;
    const delim = encoder.encode(`--${boundary}`);
    const firstDelim = indexOfBytes(bodyBytes, delim, 0);
    if (firstDelim === -1) return [];

    const keys: string[] = [];
    let cursor = firstDelim;
    while (cursor < bodyBytes.byteLength) {
      let lineEnd = cursor + delim.byteLength;
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x2d &&
        bodyBytes[lineEnd + 1] === 0x2d
      ) {
        break;
      }
      if (
        lineEnd + 1 < bodyBytes.byteLength &&
        bodyBytes[lineEnd] === 0x0d &&
        bodyBytes[lineEnd + 1] === 0x0a
      ) {
        lineEnd += 2;
      } else if (lineEnd < bodyBytes.byteLength && bodyBytes[lineEnd] === 0x0a) {
        lineEnd += 1;
      }

      const partStart = lineEnd;
      const nextDelim = indexOfBytes(bodyBytes, delim, partStart);
      if (nextDelim === -1) break;

      let partEnd = nextDelim;
      if (
        partEnd >= 2 &&
        bodyBytes[partEnd - 2] === 0x0d &&
        bodyBytes[partEnd - 1] === 0x0a
      ) {
        partEnd -= 2;
      } else if (partEnd >= 1 && bodyBytes[partEnd - 1] === 0x0a) {
        partEnd -= 1;
      }

      keys.push(
        ...extractAttachedPgpKeysFromMime(bodyBytes.subarray(partStart, partEnd), depth + 1),
      );
      cursor = nextDelim;
    }
    return keys;
  }

  const decodeHeaderFilename = (header: string, param: "filename" | "name"): string => {
    const joinedCont = Array.from(
      header.matchAll(new RegExp(`${param}\\*(\\d+)\\*?\\s*=\\s*"?([^";\\r\\n]+)"?`, "gi")),
    )
      .sort((a, b) => Number(a[1]) - Number(b[1]))
      .map((m) => m[2].replace(/^[^']*''/, ""))
      .join("");
    const direct =
      header.match(new RegExp(`${param}\\*\\s*=\\s*"?(?:[^']*''|)([^";\\r\\n]+)"?`, "i"))?.[1] ||
      header.match(new RegExp(`${param}\\s*=\\s*"?([^";\\r\\n]+)"?`, "i"))?.[1] ||
      "";
    const raw = joinedCont || direct;
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  };
  const dispFilename = decodeHeaderFilename(disp, "filename").toLowerCase();
  const ctFilename = decodeHeaderFilename(ctRaw, "name").toLowerCase();
  const isPgpKeyPart =
    ct.startsWith("application/pgp-keys") ||
    dispFilename.endsWith(".asc") ||
    ctFilename.endsWith(".asc");
  if (!isPgpKeyPart) return [];

  let text: string;
  try {
    if (cte === "base64") {
      text = new TextDecoder("utf-8", { fatal: false }).decode(
        base64ToBytes(decoderAscii.decode(split.bodyBytes)),
      );
    } else if (cte === "quoted-printable") {
      text = new TextDecoder("utf-8", { fatal: false }).decode(
        decodeQuotedPrintableBytes(split.bodyBytes),
      );
    } else {
      text = new TextDecoder("utf-8", { fatal: false }).decode(split.bodyBytes);
    }
  } catch {
    return [];
  }

  return Array.from(
    text.matchAll(
      /-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+?-----END PGP PUBLIC KEY BLOCK-----/g,
    ),
    (m) => m[0].trim(),
  );
}
