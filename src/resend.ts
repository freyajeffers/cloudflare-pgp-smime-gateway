import { connect } from "cloudflare:sockets";
import { concatBytes, splitRawEmailBytes } from "./mime.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("latin1");

export class SmtpError extends Error {
  readonly code: number;
  readonly retryable: boolean;
  readonly stage: string;
  readonly lines: string[];

  constructor(params: {
    code: number;
    retryable: boolean;
    stage: string;
    lines: string[];
    message?: string;
  }) {
    super(
      params.message ??
        `Resend SMTP error during ${params.stage}: code ${params.code} (${params.lines.join(" | ")})`,
    );
    this.name = "SmtpError";
    this.code = params.code;
    this.retryable = params.retryable;
    this.stage = params.stage;
    this.lines = params.lines;
  }
}

export interface ResendSmtpConfig {
  apiKey: string;
  host?: string;
  port?: number;
  ehloDomain: string;
  /** Connect/greeting timeout in ms (default: 8000) */
  connectTimeoutMs?: number;
  /** Per-command SMTP timeout in ms (default: 10000) */
  commandTimeoutMs?: number;
  /** DATA transfer timeout in ms (default: 20000) */
  dataTimeoutMs?: number;
  /** Max transient retries on 4xx or socket timeout (default: 1) */
  maxRetries?: number;
  /** Override retry delay in ms (defaults to jittered 500-1200ms) */
  retryDelayMs?: number;
  /** Optional socket factory for unit testing without live TCP */
  connectImpl?: typeof connect;
}

export interface SmtpSendParams {
  mailFrom: string;
  rcptTo: string;
  rawMimeBytes: Uint8Array;
  /** Optional Resend-Idempotency-Key header value (honored 24h by Resend SMTP) */
  idempotencyKey?: string;
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  stage: string,
): Promise<T> {
  if (timeoutMs <= 0) return promise;
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(
        new SmtpError({
          code: 421,
          retryable: true,
          stage,
          lines: [`Timed out after ${timeoutMs}ms`],
          message: `Resend SMTP timeout during ${stage} (${timeoutMs}ms)`,
        }),
      );
    }, timeoutMs);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Injects a `Resend-Idempotency-Key` header into raw RFC 5322 bytes if not already present.
 */
export function injectIdempotencyHeader(
  rawMimeBytes: Uint8Array,
  idempotencyKey?: string,
): Uint8Array {
  if (!idempotencyKey) return rawMimeBytes;
  const cleanKey = idempotencyKey.replace(/[\r\n]/g, "").trim();
  if (!cleanKey) return rawMimeBytes;

  const { headerBytes, bodyBytes, separator } = splitRawEmailBytes(rawMimeBytes);
  if (!separator) return rawMimeBytes;
  const headerStr = decoder.decode(headerBytes);
  if (/^resend-idempotency-key\s*:/im.test(headerStr)) {
    return rawMimeBytes;
  }
  const injected = encoder.encode(`Resend-Idempotency-Key: ${cleanKey}\r\n`);
  return concatBytes(injected, headerBytes, encoder.encode(separator), bodyBytes);
}

/**
 * Applies RFC 5321 Section 4.5.2 transparency (dot-stuffing) to raw RFC 5322 bytes
 * in a 100% binary-safe Uint8Array pass (preserves arbitrary 8bit bytes untouched).
 * Also ensures the message ends with CRLF before the terminating `.\r\n`.
 */
export function dotStuffMimeBytes(raw: Uint8Array): Uint8Array {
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
const MAX_SMTP_RESPONSE_BYTES = 65536;
const MAX_SMTP_RESPONSE_LINES = 100;
const MAX_SMTP_PAYLOAD_BYTES = 25 * 1024 * 1024;

class SmtpResponseReader {
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buffer = "";

  constructor(readable: ReadableStream<Uint8Array>) {
    this.reader = readable.getReader();
  }

  async readResponse(timeoutMs: number, stage: string): Promise<{ code: number; lines: string[] }> {
    const lines: string[] = [];

    while (true) {
      let nlIdx = this.buffer.indexOf("\n");
      while (nlIdx === -1) {
        const { value, done } = await withTimeout(
          this.reader.read(),
          timeoutMs,
          stage,
        );
        if (done) {
          throw new SmtpError({
            code: 421,
            retryable: true,
            stage,
            lines,
            message: `Unexpected EOF from SMTP server during ${stage}. Partial response: ${lines.join(" | ")} ${this.buffer}`,
          });
        }
        this.buffer += decoder.decode(value);
        if (this.buffer.length > MAX_SMTP_RESPONSE_BYTES) {
          throw new SmtpError({
            code: 500,
            retryable: false,
            stage,
            lines,
            message: `SMTP server response exceeded ${MAX_SMTP_RESPONSE_BYTES} bytes during ${stage}`,
          });
        }
        nlIdx = this.buffer.indexOf("\n");
      }

      const line = this.buffer.slice(0, nlIdx).replace(/\r$/, "");
      this.buffer = this.buffer.slice(nlIdx + 1);
      lines.push(line);
      if (lines.length > MAX_SMTP_RESPONSE_LINES) {
        throw new SmtpError({
          code: 500,
          retryable: false,
          stage,
          lines: lines.slice(0, 10),
          message: `SMTP server response exceeded ${MAX_SMTP_RESPONSE_LINES} lines during ${stage}`,
        });
      }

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
    const retryable = resp.code >= 400 && resp.code < 500;
    throw new SmtpError({
      code: resp.code,
      retryable,
      stage,
      lines: resp.lines,
      message: `Resend SMTP error during ${stage}: expected ${expectedCodes.join("/")}, got ${resp.code} (${resp.lines.join(" | ")})`,
    });
  }
}

function sanitizeEnvelopeAddress(addr: string): string {
  const angleMatch = addr.match(/<([^<>\r\n\s]+@[^<>\r\n\s]+)>/);
  const candidate = angleMatch ? angleMatch[1] : addr.trim();
  const clean = candidate.replace(/[\x00-\x1f\x7f<>\s]/g, "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) {
    throw new Error(`Invalid SMTP envelope address: ${addr}`);
  }
  return clean;
}

async function sendSingleSmtpAttempt(
  params: SmtpSendParams,
  config: ResendSmtpConfig,
  payloadBytes: Uint8Array,
): Promise<{ smtpReply: string }> {
  const host = config.host || "smtp.resend.com";
  const port = config.port ?? 465;
  if (port !== 465 && port !== 2465) {
    throw new Error(
      `Invalid SMTP port ${port}: only implicit TLS ports (465 or 2465) are supported`,
    );
  }
  const connectFn = config.connectImpl ?? connect;
  const mailFrom = sanitizeEnvelopeAddress(params.mailFrom);
  const rcptTo = sanitizeEnvelopeAddress(params.rcptTo);
  const ehloHost = config.ehloDomain.replace(/[^a-zA-Z0-9.-]/g, "") || "localhost";
  const connectTimeoutMs = config.connectTimeoutMs ?? 8000;
  const commandTimeoutMs = config.commandTimeoutMs ?? 10000;
  const dataTimeoutMs = config.dataTimeoutMs ?? 20000;

  const socket = connectFn(
    { hostname: host, port },
    { secureTransport: "on", allowHalfOpen: false },
  );

  const reader = new SmtpResponseReader(socket.readable);
  const writer = socket.writable.getWriter();

  const writeCommand = async (cmd: string, stage: string) => {
    await withTimeout(
      writer.write(encoder.encode(`${cmd}\r\n`)),
      commandTimeoutMs,
      stage,
    );
  };

  try {
    // 1. Server greeting
    const greeting = await reader.readResponse(connectTimeoutMs, "greeting");
    assertSmtpCode(greeting, [220], "greeting");

    // 2. EHLO
    await writeCommand(`EHLO ${ehloHost}`, "EHLO");
    const ehlo = await reader.readResponse(commandTimeoutMs, "EHLO");
    assertSmtpCode(ehlo, [250], "EHLO");

    // 3. AUTH PLAIN (username = "resend", password = RESEND_API_KEY)
    const authPayload = btoa(`\0resend\0${config.apiKey}`);
    await writeCommand(`AUTH PLAIN ${authPayload}`, "AUTH PLAIN");
    const authResp = await reader.readResponse(commandTimeoutMs, "AUTH PLAIN");
    assertSmtpCode(authResp, [235], "AUTH PLAIN");

    // 4. MAIL FROM
    await writeCommand(`MAIL FROM:<${mailFrom}>`, "MAIL FROM");
    const mailResp = await reader.readResponse(commandTimeoutMs, "MAIL FROM");
    assertSmtpCode(mailResp, [250], "MAIL FROM");

    // 5. RCPT TO
    await writeCommand(`RCPT TO:<${rcptTo}>`, "RCPT TO");
    const rcptResp = await reader.readResponse(commandTimeoutMs, "RCPT TO");
    assertSmtpCode(rcptResp, [250, 251], "RCPT TO");

    // 6. DATA
    await writeCommand("DATA", "DATA");
    const dataResp = await reader.readResponse(commandTimeoutMs, "DATA");
    assertSmtpCode(dataResp, [354], "DATA");

    // 7. Binary-safe dot-stuffed RFC 5322 payload + terminating ".\r\n"
    const stuffedPayload = dotStuffMimeBytes(payloadBytes);
    if (stuffedPayload.byteLength > MAX_SMTP_PAYLOAD_BYTES) {
      throw new SmtpError({
        code: 552,
        retryable: false,
        stage: "DATA transfer",
        lines: [
          `Dot-stuffed SMTP payload (${stuffedPayload.byteLength} bytes) exceeds ${MAX_SMTP_PAYLOAD_BYTES}-byte wire limit`,
        ],
      });
    }
    await withTimeout(writer.write(stuffedPayload), dataTimeoutMs, "DATA transfer");
    const acceptResp = await reader.readResponse(dataTimeoutMs, "DATA commit");
    assertSmtpCode(acceptResp, [250], "DATA commit");

    // 8. QUIT (best-effort)
    try {
      await writeCommand("QUIT", "QUIT");
      await reader.readResponse(2000, "QUIT");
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
      void socket.close().catch(() => {});
    } catch {
      // Ignore
    }
  }
}

/**
 * Sends a raw binary-safe RFC 5322 MIME message (including PGP/MIME multipart/encrypted,
 * multipart/signed, and S/MIME application/pkcs7-mime) via Resend SMTPS (smtp.resend.com:465)
 * with per-phase timeouts, Resend-Idempotency-Key injection, and 1 bounded transient retry.
 */
export async function sendRawEmailViaResendSmtp(
  params: SmtpSendParams,
  config: ResendSmtpConfig,
): Promise<{ smtpReply: string }> {
  const trimmedApiKey = config.apiKey?.trim();
  if (!trimmedApiKey) {
    throw new Error("RESEND_API_KEY secret is not configured");
  }
  if (!/^[\x21-\x7e]+$/.test(trimmedApiKey)) {
    throw new Error("Invalid SMTP API key: contains non-ASCII or whitespace characters");
  }

  const payloadBytes = injectIdempotencyHeader(
    params.rawMimeBytes,
    params.idempotencyKey,
  );
  if (payloadBytes.byteLength > MAX_SMTP_PAYLOAD_BYTES) {
    throw new Error(
      `Invalid SMTP payload size: ${payloadBytes.byteLength} bytes exceeds ${MAX_SMTP_PAYLOAD_BYTES}-byte wire limit`,
    );
  }
  const normalizedConfig: ResendSmtpConfig = {
    ...config,
    apiKey: trimmedApiKey,
  };
  const maxRetries = config.maxRetries ?? 1;

  let lastErr: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await sendSingleSmtpAttempt(params, normalizedConfig, payloadBytes);
    } catch (err) {
      lastErr = err;
      const isRetryable =
        err instanceof SmtpError
          ? err.retryable &&
            (err.stage !== "DATA commit" || Boolean(params.idempotencyKey))
          : false;

      if (!isRetryable || attempt >= maxRetries) {
        throw err;
      }

      const delay =
        config.retryDelayMs ?? Math.floor(500 + Math.random() * 700);
      await sleep(delay);
    }
  }

  throw lastErr;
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
