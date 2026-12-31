import { connect } from "cloudflare:sockets";
import { concatBytes } from "./mime.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("latin1");

export interface ResendSmtpConfig {
  apiKey: string;
  host?: string;
  port?: number;
  ehloDomain: string;
  /** Optional socket factory for unit testing without live TCP */
  connectImpl?: typeof connect;
}

export interface SmtpSendParams {
  mailFrom: string;
  rcptTo: string;
  rawMimeBytes: Uint8Array;
}

/**
 * Applies RFC 5321 Section 4.5.2 transparency (dot-stuffing) to raw RFC 5322 bytes
 * in a 100% binary-safe Uint8Array pass (preserves arbitrary 8bit bytes untouched).
 * Also ensures the message ends with CRLF before the terminating `.\r\n`.
 */
export function dotStuffMimeBytes(raw: Uint8Array): Uint8Array {
  // Count how many leading dots at start-of-line need stuffing
  let extraDots = 0;
  for (let i = 0; i < raw.byteLength; i++) {
    const isLineStart = i === 0 || raw[i - 1] === 0x0a;
    if (isLineStart && raw[i] === 0x2e /* '.' */) {
      extraDots++;
    }
  }

  const endsWithCrlf =
    raw.byteLength >= 2 &&
    raw[raw.byteLength - 2] === 0x0d &&
    raw[raw.byteLength - 1] === 0x0a;
  const trailer = endsWithCrlf
    ? encoder.encode(".\r\n")
    : encoder.encode("\r\n.\r\n");

  const out = new Uint8Array(raw.byteLength + extraDots + trailer.byteLength);
  let writePos = 0;

  for (let i = 0; i < raw.byteLength; i++) {
    const isLineStart = i === 0 || raw[i - 1] === 0x0a;
    if (isLineStart && raw[i] === 0x2e) {
      out[writePos++] = 0x2e; // stuffed dot
    }
    out[writePos++] = raw[i];
  }

  out.set(trailer, writePos);
  return out;
}

/**
 * Minimal buffered line reader for SMTP responses over a Web Streams ReadableStream.
 */
class SmtpResponseReader {
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buffer = "";

  constructor(readable: ReadableStream<Uint8Array>) {
    this.reader = readable.getReader();
  }

  async readResponse(): Promise<{ code: number; lines: string[] }> {
    const lines: string[] = [];

    while (true) {
      let nlIdx = this.buffer.indexOf("\n");
      while (nlIdx === -1) {
        const { value, done } = await this.reader.read();
        if (done) {
          throw new Error(
            `Unexpected EOF from SMTP server. Partial response: ${lines.join(" | ")} ${this.buffer}`,
          );
        }
        this.buffer += decoder.decode(value);
        nlIdx = this.buffer.indexOf("\n");
      }

      const line = this.buffer.slice(0, nlIdx).replace(/\r$/, "");
      this.buffer = this.buffer.slice(nlIdx + 1);
      lines.push(line);

      // RFC 5321: final line of a reply has a space (or EOL) at index 3, e.g. "250 OK" vs "250-PIPELINING"
      if (line.length >= 3 && /^\d{3}(?: |$)/.test(line)) {
        const code = Number.parseInt(line.slice(0, 3), 10);
        return { code, lines };
      }
    }
  }

  release(): void {
    try {
      this.reader.releaseLock();
    } catch {
      // Ignore already released
    }
  }
}

function assertSmtpCode(
  resp: { code: number; lines: string[] },
  expectedCodes: number[],
  stage: string,
): void {
  if (!expectedCodes.includes(resp.code)) {
    throw new Error(
      `Resend SMTP error during ${stage}: expected ${expectedCodes.join("/")}, got ${resp.code} (${resp.lines.join(" | ")})`,
    );
  }
}

function sanitizeEnvelopeAddress(addr: string): string {
  const clean = addr.replace(/[\r\n<>]/g, "").trim();
  if (!clean.includes("@")) {
    throw new Error(`Invalid SMTP envelope address: ${addr}`);
  }
  return clean;
}

/**
 * Sends a raw binary-safe RFC 5322 MIME message (including PGP/MIME multipart/encrypted
 * and multipart/signed) via Resend SMTPS (smtp.resend.com:465, implicit TLS) using
 * Cloudflare Workers native `cloudflare:sockets`.
 */
export async function sendRawEmailViaResendSmtp(
  params: SmtpSendParams,
  config: ResendSmtpConfig,
): Promise<{ smtpReply: string }> {
  if (!config.apiKey) {
    throw new Error("RESEND_API_KEY secret is not configured");
  }

  const host = config.host || "smtp.resend.com";
  const port = config.port ?? 465;
  const connectFn = config.connectImpl ?? connect;
  const mailFrom = sanitizeEnvelopeAddress(params.mailFrom);
  const rcptTo = sanitizeEnvelopeAddress(params.rcptTo);
  const ehloHost = config.ehloDomain.replace(/[^a-zA-Z0-9.-]/g, "") || "localhost";

  const socket = connectFn(
    { hostname: host, port },
    { secureTransport: "on", allowHalfOpen: false },
  );

  const reader = new SmtpResponseReader(socket.readable);
  const writer = socket.writable.getWriter();

  const writeCommand = async (cmd: string) => {
    await writer.write(encoder.encode(`${cmd}\r\n`));
  };

  try {
    // 1. Server greeting
    const greeting = await reader.readResponse();
    assertSmtpCode(greeting, [220], "greeting");

    // 2. EHLO
    await writeCommand(`EHLO ${ehloHost}`);
    const ehlo = await reader.readResponse();
    assertSmtpCode(ehlo, [250], "EHLO");

    // 3. AUTH PLAIN (username = "resend", password = RESEND_API_KEY)
    const authPayload = btoa(`\0resend\0${config.apiKey}`);
    await writeCommand(`AUTH PLAIN ${authPayload}`);
    const authResp = await reader.readResponse();
    assertSmtpCode(authResp, [235], "AUTH PLAIN");

    // 4. MAIL FROM
    await writeCommand(`MAIL FROM:<${mailFrom}>`);
    const mailResp = await reader.readResponse();
    assertSmtpCode(mailResp, [250], "MAIL FROM");

    // 5. RCPT TO
    await writeCommand(`RCPT TO:<${rcptTo}>`);
    const rcptResp = await reader.readResponse();
    assertSmtpCode(rcptResp, [250, 251], "RCPT TO");

    // 6. DATA
    await writeCommand("DATA");
    const dataResp = await reader.readResponse();
    assertSmtpCode(dataResp, [354], "DATA");

    // 7. Binary-safe dot-stuffed RFC 5322 payload + terminating ".\r\n"
    const stuffedPayload = dotStuffMimeBytes(params.rawMimeBytes);
    await writer.write(stuffedPayload);
    const acceptResp = await reader.readResponse();
    assertSmtpCode(acceptResp, [250], "DATA commit");

    // 8. QUIT (best-effort)
    try {
      await writeCommand("QUIT");
      await reader.readResponse();
    } catch {
      // Some servers close immediately after QUIT
    }

    return { smtpReply: acceptResp.lines.join(" | ") };
  } finally {
    reader.release();
    try {
      writer.releaseLock();
    } catch {
      // Ignore
    }
    try {
      await socket.close();
    } catch {
      // Ignore
    }
  }
}

/**
 * Helper for tests/debugging: strips dot-stuffing and trailing `.\r\n` from an SMTP DATA stream.
 */
export function unstuffSmtpData(stuffed: Uint8Array): Uint8Array {
  const chunks: Uint8Array[] = [];
  let lineStart = 0;

  for (let i = 0; i < stuffed.byteLength; i++) {
    if (stuffed[i] === 0x0a || i === stuffed.byteLength - 1) {
      const lineEnd = i + 1;
      const line = stuffed.subarray(lineStart, lineEnd);
      // Terminating ".\r\n" or ".\n"
      if (
        (line.byteLength === 3 &&
          line[0] === 0x2e &&
          line[1] === 0x0d &&
          line[2] === 0x0a) ||
        (line.byteLength === 2 && line[0] === 0x2e && line[1] === 0x0a)
      ) {
        break;
      }
      if (line.byteLength >= 2 && line[0] === 0x2e && line[1] === 0x2e) {
        chunks.push(line.subarray(1));
      } else {
        chunks.push(line);
      }
      lineStart = lineEnd;
    }
  }

  return concatBytes(...chunks);
}
