import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  extractMimeBoundary,
  getHeaderValue,
  indexOfBytes,
  sanitizeHeaderValue,
  splitRawEmailBytes,
  wrapBase64Lines,
} from "./mime.js";
import type {
  InboundProcessResult,
  SignatureVerificationResult,
} from "./types.js";
import { parseEmailAddress } from "./wkd.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder("latin1");

const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_EMAIL_ADDRESS = "1.2.840.113549.1.9.1";
const OID_SAN_EXTENSION = "2.5.29.17";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME = "1.2.840.113549.1.9.5";
const OID_SMIME_CAPABILITIES = "1.2.840.113549.1.9.15";
const OID_AES256_CBC = "2.16.840.1.101.3.4.1.42";
const OID_AES128_CBC = "2.16.840.1.101.3.4.1.2";
const OID_AES256_GCM = "2.16.840.1.101.3.4.1.46";
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return null;
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Ensures canonical RFC 5322 / RFC 8551 CRLF (`\r\n`) line endings before S/MIME signing.
 */
export function canonicalizeCrlfBytes(bytes: Uint8Array): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i];
    if (b === 0x0a && (i === 0 || bytes[i - 1] !== 0x0d)) {
      out.push(0x0d, 0x0a);
    } else {
      out.push(b);
    }
  }
  return new Uint8Array(out);
}

/**
 * Parses one or more X.509 certificates from a PEM string (leaf + optional intermediates/CA bundle).
 */
export function parsePemCertificates(pem: string): pkijs.Certificate[] {
  const certs: pkijs.Certificate[] = [];
  const matches = pem.matchAll(
    /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g,
  );
  for (const m of matches) {
    const der = base64ToBytes(m[1]);
    certs.push(pkijs.Certificate.fromBER(toArrayBuffer(der)));
  }
  return certs;
}

/**
 * Encodes an X.509 Certificate to standard 64-char PEM.
 */
export function certToPem(cert: pkijs.Certificate): string {
  const der = new Uint8Array(cert.toSchema().toBER());
  const b64 = wrapBase64Lines(bytesToBase64(der), 64);
  return `-----BEGIN CERTIFICATE-----\r\n${b64}\r\n-----END CERTIFICATE-----`;
}

/**
 * Parses a PKCS#8 PEM private key (`-----BEGIN PRIVATE KEY-----`) into raw DER ArrayBuffer.
 */
export function parsePkcs8PrivateKeyPem(pem: string): ArrayBuffer {
  const m = pem.match(
    /-----BEGIN PRIVATE KEY-----([\s\S]*?)-----END PRIVATE KEY-----/,
  );
  if (!m) {
    throw new Error(
      "SMIME_PRIVATE_KEY_PEM must be an unencrypted PKCS#8 PEM block (-----BEGIN PRIVATE KEY-----)",
    );
  }
  return toArrayBuffer(base64ToBytes(m[1]));
}

/**
 * Imports a PKCS#8 private key into WebCrypto for CMS SignedData signing,
 * automatically detecting RSA vs ECDSA from the certificate's SubjectPublicKeyInfo.
 */
export async function importSmimeSigningKey(
  pkcs8Der: ArrayBuffer,
  cert: pkijs.Certificate,
): Promise<CryptoKey> {
  const algId = cert.subjectPublicKeyInfo.algorithm.algorithmId;
  if (algId === OID_EC_PUBLIC_KEY) {
    // Detect named curve from EC parameters OID (default P-256)
    const paramsOid = (
      cert.subjectPublicKeyInfo.algorithm.algorithmParams as
        | asn1js.ObjectIdentifier
        | undefined
    )?.valueBlock?.toString?.();
    let namedCurve = "P-256";
    if (paramsOid === "1.3.132.0.34") namedCurve = "P-384";
    else if (paramsOid === "1.3.132.0.35") namedCurve = "P-521";

    return crypto.subtle.importKey(
      "pkcs8",
      pkcs8Der,
      { name: "ECDSA", namedCurve },
      false,
      ["sign"],
    );
  }

  return crypto.subtle.importKey(
    "pkcs8",
    pkcs8Der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

/**
 * Computes the uppercase SHA-256 certificate thumbprint.
 */
export async function getCertificateThumbprintSha256(
  cert: pkijs.Certificate,
): Promise<string> {
  const der = cert.toSchema().toBER();
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", der));
  return bytesToHex(digest).toUpperCase();
}

/**
 * Extracts all RFC 822 email addresses from a certificate's SubjectAltName extension
 * and legacy Subject emailAddress RDN.
 */
export function extractCertificateEmails(cert: pkijs.Certificate): string[] {
  const emails = new Set<string>();

  if (cert.extensions) {
    for (const ext of cert.extensions) {
      if (ext.extnID !== OID_SAN_EXTENSION) continue;
      const parsed = ext.parsedValue as pkijs.GeneralNames | undefined;
      if (parsed?.names) {
        for (const gn of parsed.names) {
          // GeneralName type 1 = rfc822Name (IA5String)
          if (gn.type === 1 && typeof gn.value === "string") {
            const p = parseEmailAddress(gn.value);
            if (p) emails.add(p.normalized);
          }
        }
      }
    }
  }

  for (const rdn of cert.subject.typesAndValues) {
    if (rdn.type === OID_EMAIL_ADDRESS) {
      const val = rdn.value?.valueBlock?.value;
      if (typeof val === "string") {
        const p = parseEmailAddress(val);
        if (p) emails.add(p.normalized);
      }
    }
  }

  return [...emails];
}

/**
 * Detects whether an email Content-Type is an S/MIME payload (modern or legacy x-pkcs7).
 */
export function detectSmimeKind(
  contentType: string,
): "enveloped" | "signed_opaque" | "signed_multipart" | "compressed" | null {
  const lower = contentType.toLowerCase();
  if (
    lower.includes("multipart/signed") &&
    (lower.includes("application/pkcs7-signature") ||
      lower.includes("application/x-pkcs7-signature"))
  ) {
    return "signed_multipart";
  }
  if (
    lower.includes("application/pkcs7-mime") ||
    lower.includes("application/x-pkcs7-mime")
  ) {
    if (lower.includes("signed-data")) return "signed_opaque";
    if (lower.includes("compressed-data")) return "compressed";
    // Default smime-type for pkcs7-mime (when omitted by older clients) is enveloped-data
    return "enveloped";
  }
  return null;
}

/**
 * Computes the RFC 8162 DANE SMIMEA DNS owner name: `<sha256-28bytes-hex>._smimecert.<domain>`.
 */
export async function computeDaneSmimeaName(
  email: string,
): Promise<string | null> {
  const parsed = parseEmailAddress(email);
  if (!parsed) return null;
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(parsed.localPart)),
  );
  return `${bytesToHex(digest.subarray(0, 28))}._smimecert.${parsed.domain}`;
}

function parseSmimeaRdata(rdata: string): Uint8Array | null {
  const trimmed = rdata.trim();
  let raw: Uint8Array | null = null;
  const genericMatch = trimmed.match(/^\\#\s+\d+\s+([0-9a-fA-F\s]+)$/);
  if (genericMatch) {
    raw = hexToBytes(genericMatch[1]);
  } else {
    // Presentation format: `<usage> <selector> <matchingType> <hex...>`
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 4) {
      const usage = Number(parts[0]);
      const selector = Number(parts[1]);
      const matching = Number(parts[2]);
      const assoc = hexToBytes(parts.slice(3).join(""));
      if (
        Number.isInteger(usage) &&
        Number.isInteger(selector) &&
        Number.isInteger(matching) &&
        assoc
      ) {
        raw = new Uint8Array(3 + assoc.byteLength);
        raw[0] = usage;
        raw[1] = selector;
        raw[2] = matching;
        raw.set(assoc, 3);
      }
    }
  }
  // RFC 8162: usage 1 (DANE-TA/PKIX-EE) or 3 (DANE-EE), selector=0 (Full Cert), matchingType=0 (Full DER)
  if (
    !raw ||
    raw.byteLength <= 3 ||
    (raw[0] !== 1 && raw[0] !== 3) ||
    raw[1] !== 0 ||
    raw[2] !== 0
  ) {
    return null;
  }
  return raw.subarray(3);
}

/**
 * Discovers a recipient's X.509 S/MIME certificate via:
 *   1. KV cache / pinned cert (`smime-cert:<email>`)
 *   2. DANE SMIMEA (RFC 8162 TYPE53 via Cloudflare DoH)
 */
/**
 * Returns true if an X.509 certificate is within its [notBefore, notAfter] validity window.
 */
export function isCertificateCurrentlyValid(
  cert: pkijs.Certificate,
  now = new Date(),
): boolean {
  try {
    const nb = cert.notBefore?.value;
    const na = cert.notAfter?.value;
    if (!(nb instanceof Date) || !(na instanceof Date)) return false;
    if (Number.isNaN(nb.getTime()) || Number.isNaN(na.getTime())) return false;
    const nowMs = now.getTime();
    if (nowMs < nb.getTime() || nowMs > na.getTime()) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Exports a parsed PKIjs X.509 certificate as raw DER bytes (for /smime.cer downloads).
 */

/**
 * Checks whether an X.509 certificate's KeyUsage extension (OID 2.5.29.15) permits encryption.
 * Returns true if KeyUsage is absent (per RFC 5280), or if keyEncipherment (bit 2, 0x20)
 * or keyAgreement (bit 4, 0x08) is set. Rejects digitalSignature-only enterprise signing certs.
 */
const OID_EXT_KEY_USAGE = "2.5.29.37";
const OID_EKU_EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4";
const OID_EKU_ANY = "2.5.29.37.0";

export function certSupportsEncryption(cert: pkijs.Certificate): boolean {
  // 1. Check ExtendedKeyUsage (OID 2.5.29.37) if present: must include id-kp-emailProtection or anyExtendedKeyUsage
  const ekuExt = cert.extensions?.find((ext) => ext.extnID === OID_EXT_KEY_USAGE);
  if (ekuExt) {
    try {
      let keyPurposes: string[] | undefined = (
        ekuExt.parsedValue as pkijs.ExtKeyUsage | undefined
      )?.keyPurposes;
      if (!Array.isArray(keyPurposes) && ekuExt.extnValue) {
        const decodedEku = asn1js.fromBER(
          toArrayBuffer(new Uint8Array(ekuExt.extnValue.valueBlock.valueHexView)),
        );
        if (decodedEku.offset !== -1) {
          const parsedEku = new pkijs.ExtKeyUsage({ schema: decodedEku.result });
          keyPurposes = parsedEku.keyPurposes;
        }
      }
      if (!Array.isArray(keyPurposes) || keyPurposes.length === 0) {
        return false;
      }
      const allowsEmail =
        keyPurposes.includes(OID_EKU_EMAIL_PROTECTION) ||
        keyPurposes.includes(OID_EKU_ANY);
      if (!allowsEmail) return false;
    } catch {
      return false;
    }
  }

  // 2. Check KeyUsage (OID 2.5.29.15) if present: require keyEncipherment (bit 2, 0x20) or keyAgreement (bit 4, 0x08)
  const kuExt = cert.extensions?.find((ext) => ext.extnID === "2.5.29.15");
  if (!kuExt) return true;
  try {
    let bitStr: asn1js.BitString | undefined;
    if (kuExt.parsedValue instanceof asn1js.BitString) {
      bitStr = kuExt.parsedValue;
    } else if (kuExt.extnValue) {
      const rawOctets = new Uint8Array(kuExt.extnValue.valueBlock.valueHexView);
      const decoded = asn1js.fromBER(toArrayBuffer(rawOctets));
      if (decoded.offset !== -1 && decoded.result instanceof asn1js.BitString) {
        bitStr = decoded.result;
      }
    }
    if (!bitStr) return false;
    const rawBits = new Uint8Array(bitStr.valueBlock.valueHexView);
    if (rawBits.byteLength === 0) return false;
    let firstByte = rawBits[0];
    // Mask off unused trailing bits when the bitstring is a single byte
    if (rawBits.byteLength === 1 && bitStr.valueBlock.unusedBits > 0) {
      const mask = (0xff << bitStr.valueBlock.unusedBits) & 0xff;
      firstByte &= mask;
    }
    // RFC 5280 KeyUsage bit positions in MSB-first bitstring:
    // bit 0 (0x80): digitalSignature, bit 2 (0x20): keyEncipherment, bit 4 (0x08): keyAgreement
    return (firstByte & 0x20) !== 0 || (firstByte & 0x08) !== 0;
  } catch {
    return false;
  }
}

export function certToDer(cert: pkijs.Certificate): Uint8Array {
  return new Uint8Array(cert.toSchema().toBER());
}

const MAX_CACHED_SMIME_IDENTITIES = 8;
const cachedSmimeIdentities = new Map<
  string,
  { certs: pkijs.Certificate[]; pkcs8?: ArrayBuffer }
>();

let cachedTrustedCaEntry: {
  pem: string;
  certs: pkijs.Certificate[];
} | null = null;

/**
 * Isolate-level bounded memoized parser for static & per-user household SMIME_CERT_PEM + SMIME_PRIVATE_KEY_PEM secrets.
 */
export function getCachedSmimeIdentity(
  certPem: string,
  keyPem?: string,
): { certs: pkijs.Certificate[]; pkcs8?: ArrayBuffer } {
  const cacheKey = `${certPem}\u0000${keyPem ?? ""}`;
  const hit = cachedSmimeIdentities.get(cacheKey);
  if (hit) {
    return hit;
  }
  const certs = parsePemCertificates(certPem);
  const pkcs8 = keyPem ? parsePkcs8PrivateKeyPem(keyPem) : undefined;
  const entry = { certs, pkcs8 };
  if (cachedSmimeIdentities.size >= MAX_CACHED_SMIME_IDENTITIES) {
    const oldestKey = cachedSmimeIdentities.keys().next().value;
    if (oldestKey !== undefined) cachedSmimeIdentities.delete(oldestKey);
  }
  cachedSmimeIdentities.set(cacheKey, entry);
  return entry;
}

/**
 * Isolate-level memoized parser for static SMIME_TRUSTED_CA_PEM bundles.
 */
export function getCachedTrustedCaCerts(pem?: string): pkijs.Certificate[] | undefined {
  if (!pem || !pem.trim()) return undefined;
  if (cachedTrustedCaEntry && cachedTrustedCaEntry.pem === pem) {
    return cachedTrustedCaEntry.certs;
  }
  const certs = parsePemCertificates(pem);
  cachedTrustedCaEntry = { pem, certs };
  return certs.length > 0 ? certs : undefined;
}

export async function discoverSmimeCertificate(
  email: string,
  options: {
    kv?: KVNamespace;
    fetchImpl?: typeof fetch;
    daneRequireDnssec?: boolean;
    timeoutMs?: number;
    negativeCacheTtlSeconds?: number;
  } = {},
): Promise<{
  status: "found" | "not_found";
  method?: "smime_kv_cache" | "dane_smimea";
  certificate?: pkijs.Certificate;
}> {
  const parsed = parseEmailAddress(email);
  if (!parsed) return { status: "not_found" };

  const missKey = `smime-miss:${parsed.normalized}`;

  if (options.kv) {
    try {
      const cachedPem = await options.kv.get(`smime-cert:${parsed.normalized}`);
      if (cachedPem) {
        const certs = parsePemCertificates(cachedPem);
        if (
          certs.length > 0 &&
          isCertificateCurrentlyValid(certs[0]) &&
          certSupportsEncryption(certs[0])
        ) {
          return {
            status: "found",
            method: "smime_kv_cache",
            certificate: certs[0],
          };
        }
      }
      // Check short-TTL negative cache before issuing external DoH request
      const missSentinel = await options.kv.get(missKey);
      if (missSentinel === "0") {
        return { status: "not_found" };
      }
    } catch {
      // Fall through to DANE SMIMEA
    }
  }

  const recordNegativeMiss = async (): Promise<void> => {
    if (!options.kv) return;
    const negTtl = Math.max(60, options.negativeCacheTtlSeconds ?? 1800);
    await options.kv.put(missKey, "0", { expirationTtl: negTtl }).catch(() => {});
  };

  const ownerName = await computeDaneSmimeaName(parsed.normalized);
  if (!ownerName) return { status: "not_found" };

  const fetchFn = options.fetchImpl ?? fetch;
  const requireDnssec = options.daneRequireDnssec ?? true;
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(ownerName)}&type=SMIMEA`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 2000);
    const res = await fetchFn(url, {
      method: "GET",
      headers: { Accept: "application/dns-json" },
      signal: controller.signal,
    }).finally(() => clearTimeout(timer));

    if (!res.ok) {
      // Do not negative-cache transient 429/5xx DoH outages
      if (res.status >= 400 && res.status < 500 && res.status !== 429) {
        await recordNegativeMiss();
      }
      return { status: "not_found" };
    }
    const json = (await res.json()) as {
      Status?: number;
      AD?: boolean;
      Answer?: Array<{ type?: number; data?: string; TTL?: number }>;
    };
    if (json.Status === 2) {
      // SERVFAIL is transient; do not negative-cache
      return { status: "not_found" };
    }
    if (json.Status !== 0 || !Array.isArray(json.Answer)) {
      await recordNegativeMiss();
      return { status: "not_found" };
    }
    if (requireDnssec && json.AD !== true) {
      await recordNegativeMiss();
      return { status: "not_found" };
    }

    for (const ans of json.Answer) {
      if (ans.type !== 53 || !ans.data) continue;
      const certDer = parseSmimeaRdata(ans.data);
      if (!certDer) continue;
      try {
        const cert = pkijs.Certificate.fromBER(toArrayBuffer(certDer));
        if (!isCertificateCurrentlyValid(cert)) continue;
        if (!certSupportsEncryption(cert)) continue;
        const certEmails = extractCertificateEmails(cert);
        if (certEmails.length === 0 || !certEmails.includes(parsed.normalized)) {
          continue;
        }
        if (options.kv) {
          const dnsTtl = typeof ans.TTL === "number" && ans.TTL >= 60 ? ans.TTL : 86400;
          const remainingCertSecs = Math.max(
            60,
            Math.floor((cert.notAfter.value.getTime() - Date.now()) / 1000),
          );
          const cacheTtl = Math.max(60, Math.min(86400 * 7, dnsTtl, remainingCertSecs));
          await options.kv
            .put(`smime-cert:${parsed.normalized}`, certToPem(cert), {
              expirationTtl: cacheTtl,
            })
            .catch(() => {});
          await options.kv.delete?.(missKey)?.catch(() => {});
        }
        return { status: "found", method: "dane_smimea", certificate: cert };
      } catch {
        continue;
      }
    }
  } catch {
    return { status: "not_found" };
  }

  await recordNegativeMiss();
  return { status: "not_found" };
}

/**
 * Builds RFC 8551 Section 2.5.2 sMIMECapabilities attribute advertising
 * universally compatible ciphers (AES-256-CBC, AES-128-CBC, AES-256-GCM, SHA-256).
 */
function buildSmimeCapabilitiesAttribute(): pkijs.Attribute {
  const capSeq = new asn1js.Sequence({
    value: [
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: OID_AES256_CBC })],
      }),
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: OID_AES128_CBC })],
      }),
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: OID_AES256_GCM })],
      }),
      new asn1js.Sequence({
        value: [new asn1js.ObjectIdentifier({ value: OID_SHA256 })],
      }),
    ],
  });
  return new pkijs.Attribute({
    type: OID_SMIME_CAPABILITIES,
    values: [capSeq],
  });
}

/**
 * Creates a detached RFC 8551 CMS SignedData (`smime.p7s`) over a canonical CRLF MIME entity.
 */
export async function signSmimeDetached(params: {
  entityBytes: Uint8Array;
  signerCert: pkijs.Certificate;
  signerPrivateKeyPkcs8: ArrayBuffer;
  chainCerts?: pkijs.Certificate[];
}): Promise<{ canonicalEntityBytes: Uint8Array; signatureDer: Uint8Array }> {
  const canonicalEntityBytes = canonicalizeCrlfBytes(params.entityBytes);
  const dataBuffer = toArrayBuffer(canonicalEntityBytes);
  const digest = await crypto.subtle.digest("SHA-256", dataBuffer);

  const signedAttrs = new pkijs.SignedAndUnsignedAttributes({
    type: 0,
    attributes: [
      new pkijs.Attribute({
        type: OID_CONTENT_TYPE,
        values: [new asn1js.ObjectIdentifier({ value: pkijs.id_ContentType_Data })],
      }),
      new pkijs.Attribute({
        type: OID_SIGNING_TIME,
        values: [new asn1js.UTCTime({ valueDate: new Date() })],
      }),
      new pkijs.Attribute({
        type: OID_MESSAGE_DIGEST,
        values: [new asn1js.OctetString({ valueHex: digest })],
      }),
      buildSmimeCapabilitiesAttribute(),
    ],
  });

  const certs = [params.signerCert, ...(params.chainCerts ?? [])];
  const signedData = new pkijs.SignedData({
    version: 1,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: pkijs.id_ContentType_Data,
    }),
    signerInfos: [
      new pkijs.SignerInfo({
        version: 1,
        sid: new pkijs.IssuerAndSerialNumber({
          issuer: params.signerCert.issuer,
          serialNumber: params.signerCert.serialNumber,
        }),
        signedAttrs,
      }),
    ],
    certificates: certs,
  });

  const signingKey = await importSmimeSigningKey(
    params.signerPrivateKeyPkcs8,
    params.signerCert,
  );
  await signedData.sign(signingKey, 0, "SHA-256", dataBuffer);

  const contentInfo = new pkijs.ContentInfo({
    contentType: pkijs.ContentInfo.SIGNED_DATA,
    content: signedData.toSchema(true),
  });

  return {
    canonicalEntityBytes,
    signatureDer: new Uint8Array(contentInfo.toSchema().toBER()),
  };
}

/**
 * Encrypts a binary MIME entity as RFC 8551 CMS EnvelopedData (`smime.p7m`)
 * using AES-256-CBC by default for universal compatibility across Apple Mail, Outlook, Gmail, and Thunderbird.
 */
export async function encryptSmimeEnveloped(params: {
  payloadBytes: Uint8Array;
  recipientCert: pkijs.Certificate;
  senderCert?: pkijs.Certificate;
  cipher?: "AES-CBC" | "AES-GCM";
  rsaPadding?: "RSA-OAEP" | "RSAES-PKCS1-v1_5";
}): Promise<Uint8Array> {
  const enveloped = new pkijs.EnvelopedData();

  const addCert = (cert: pkijs.Certificate) => {
    const algId = cert.subjectPublicKeyInfo.algorithm.algorithmId;
    if (algId === OID_EC_PUBLIC_KEY) {
      enveloped.addRecipientByCertificate(cert, { kdfAlgorithm: "SHA-256" });
    } else if (params.rsaPadding === "RSAES-PKCS1-v1_5") {
      enveloped.addRecipientByCertificate(cert);
    } else {
      enveloped.addRecipientByCertificate(cert, { oaepHashAlgorithm: "SHA-256" });
    }
  };

  if (!isCertificateCurrentlyValid(params.recipientCert)) {
    throw new Error("Recipient S/MIME certificate is expired or not yet valid");
  }
  if (!certSupportsEncryption(params.recipientCert)) {
    throw new Error("Recipient S/MIME certificate KeyUsage/EKU does not permit encryption");
  }
  addCert(params.recipientCert);
  if (params.senderCert) {
    const recipThumb = await getCertificateThumbprintSha256(params.recipientCert);
    const senderThumb = await getCertificateThumbprintSha256(params.senderCert);
    if (
      senderThumb !== recipThumb &&
      isCertificateCurrentlyValid(params.senderCert) &&
      certSupportsEncryption(params.senderCert)
    ) {
      addCert(params.senderCert);
    }
  }

  // Enforce AES-256-CBC for RFC 5652 EnvelopedData (AES-GCM requires AuthEnvelopedData OID 1.2.840.113549.1.9.16.1.23)
  if (params.cipher && params.cipher !== "AES-CBC") {
    throw new Error(
      `Unsupported S/MIME EnvelopedData cipher "${params.cipher}": only AES-CBC is supported in RFC 5652 EnvelopedData`,
    );
  }
  const cipherName = "AES-CBC";
  await enveloped.encrypt(
    { name: cipherName, length: 256 } as { name: string; length: number },
    toArrayBuffer(params.payloadBytes),
  );

  const contentInfo = new pkijs.ContentInfo({
    contentType: pkijs.ContentInfo.ENVELOPED_DATA,
    content: enveloped.toSchema(),
  });
  return new Uint8Array(contentInfo.toSchema().toBER());
}

/**
 * Wraps a canonical MIME entity + detached CMS signature DER into an RFC 8551
 * `multipart/signed; protocol="application/pkcs7-signature"; micalg="sha-256"` MIME entity.
 */
export function buildSmimeMultipartSignedEntityBytes(params: {
  canonicalEntityBytes: Uint8Array;
  signatureDer: Uint8Array;
}): { boundary: string; entityBytes: Uint8Array } {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const boundary = `smime-signed-${bytesToHex(bytes)}`;
  const sigB64 = wrapBase64Lines(bytesToBase64(params.signatureDer), 76);

  const header = encoder.encode(
    `Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg="sha-256"; boundary="${boundary}"\r\n\r\n--${boundary}\r\n`,
  );
  const part2 = encoder.encode(
    `\r\n--${boundary}\r\n` +
      `Content-Type: application/pkcs7-signature; name="smime.p7s"\r\n` +
      `Content-Transfer-Encoding: base64\r\n` +
      `Content-Disposition: attachment; filename="smime.p7s"\r\n\r\n` +
      `${sigB64}\r\n` +
      `--${boundary}--\r\n`,
  );

  return {
    boundary,
    entityBytes: concatBytes(header, params.canonicalEntityBytes, part2),
  };
}

/**
 * Wraps CMS EnvelopedData DER in a complete RFC 8551 `application/pkcs7-mime` RFC 5322 email.
 */
export function buildSmimeEnvelopedEmailBytes(params: {
  fromHeader: string;
  toHeader: string;
  ccHeader?: string | null;
  replyToHeader?: string | null;
  subjectHeader: string;
  dateHeader: string;
  messageIdHeader: string;
  inReplyTo?: string | null;
  references?: string | null;
  extraHeaders?: Record<string, string>;
  envelopedDer: Uint8Array;
}): Uint8Array {
  const lines = [
    `From: ${sanitizeHeaderValue(params.fromHeader)}`,
    `To: ${sanitizeHeaderValue(params.toHeader)}`,
  ];
  if (params.ccHeader) {
    lines.push(`Cc: ${sanitizeHeaderValue(params.ccHeader)}`);
  }
  if (params.replyToHeader) {
    lines.push(`Reply-To: ${sanitizeHeaderValue(params.replyToHeader)}`);
  }
  lines.push(
    `Subject: ${sanitizeHeaderValue(params.subjectHeader)}`,
    `Date: ${sanitizeHeaderValue(params.dateHeader)}`,
    `Message-ID: ${sanitizeHeaderValue(params.messageIdHeader)}`,
  );
  if (params.inReplyTo) {
    lines.push(`In-Reply-To: ${sanitizeHeaderValue(params.inReplyTo)}`);
  }
  if (params.references) {
    lines.push(`References: ${sanitizeHeaderValue(params.references)}`);
  }
  if (params.extraHeaders) {
    for (const [k, v] of Object.entries(params.extraHeaders)) {
      lines.push(`${k}: ${sanitizeHeaderValue(v)}`);
    }
  }
  lines.push(
    "MIME-Version: 1.0",
    'Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"',
    "Content-Transfer-Encoding: base64",
    'Content-Disposition: attachment; filename="smime.p7m"',
  );

  const bodyB64 = wrapBase64Lines(bytesToBase64(params.envelopedDer), 76);
  return encoder.encode(`${lines.join("\r\n")}\r\n\r\n${bodyB64}\r\n`);
}

function extractSmimeMultipartSignedParts(
  contentType: string,
  bodyBytes: Uint8Array,
): { signedEntityBytes: Uint8Array; signatureDer: Uint8Array } | null {
  const boundary = extractMimeBoundary(contentType);
  if (!boundary) return null;

  const delim = encoder.encode(`--${boundary}`);
  const firstIdx = indexOfBytes(bodyBytes, delim, 0);
  if (firstIdx === -1) return null;

  let p1Start = firstIdx + delim.byteLength;
  if (bodyBytes[p1Start] === 0x0d && bodyBytes[p1Start + 1] === 0x0a) {
    p1Start += 2;
  } else if (bodyBytes[p1Start] === 0x0a) {
    p1Start += 1;
  }

  const secondIdx = indexOfBytes(bodyBytes, delim, p1Start);
  if (secondIdx === -1) return null;

  let p1End = secondIdx;
  if (bodyBytes[p1End - 2] === 0x0d && bodyBytes[p1End - 1] === 0x0a) {
    p1End -= 2;
  } else if (bodyBytes[p1End - 1] === 0x0a) {
    p1End -= 1;
  }
  const signedEntityBytes = bodyBytes.subarray(p1Start, p1End);

  let p2Start = secondIdx + delim.byteLength;
  if (bodyBytes[p2Start] === 0x0d && bodyBytes[p2Start + 1] === 0x0a) {
    p2Start += 2;
  } else if (bodyBytes[p2Start] === 0x0a) {
    p2Start += 1;
  }

  const closeDelim = encoder.encode(`--${boundary}--`);
  const closeIdx = indexOfBytes(bodyBytes, closeDelim, p2Start);
  const p2End = closeIdx !== -1 ? closeIdx : bodyBytes.byteLength;
  const part2Raw = bodyBytes.subarray(p2Start, p2End);
  const part2Split = splitRawEmailBytes(part2Raw);
  const cte = (
    part2Split.separator
      ? getHeaderValue(part2Split.headerBytes, "content-transfer-encoding") || "base64"
      : "base64"
  )
    .trim()
    .toLowerCase();

  const sigBody = part2Split.separator ? part2Split.bodyBytes : part2Raw;
  const signatureDer =
    cte === "binary" ? sigBody : base64ToBytes(decoder.decode(sigBody));

  return { signedEntityBytes, signatureDer };
}

async function verifyCmsSignedData(params: {
  cmsDer: Uint8Array;
  detachedDataBytes?: Uint8Array;
  senderEmail: string;
  trustedCaCerts?: pkijs.Certificate[];
  kv?: KVNamespace;
}): Promise<{
  verification: SignatureVerificationResult;
  encapsulatedContentBytes?: Uint8Array;
}> {
  try {
    const contentInfo = pkijs.ContentInfo.fromBER(toArrayBuffer(params.cmsDer));
    if (contentInfo.contentType !== pkijs.ContentInfo.SIGNED_DATA) {
      return {
        verification: {
          status: "error",
          signerEmail: params.senderEmail,
          wkdMethod: "smime_cms",
          detail: "CMS ContentInfo is not SignedData",
        },
      };
    }

    const signedData = new pkijs.SignedData({ schema: contentInfo.content });
    const checkChain = Boolean(
      params.trustedCaCerts && params.trustedCaCerts.length > 0,
    );

    const normalizedSender =
      parseEmailAddress(params.senderEmail)?.normalized ??
      params.senderEmail.toLowerCase();

    const runVerifyForSigner = async (signerIdx: number, dataBuf?: ArrayBuffer) =>
      signedData.verify({
        signer: signerIdx,
        ...(dataBuf ? { data: dataBuf } : {}),
        trustedCerts: params.trustedCaCerts ?? [],
        checkChain,
        extendedMode: true,
      });

    const signerCount = Math.max(1, signedData.signerInfos?.length ?? 1);
    let verifyRes: Awaited<ReturnType<typeof runVerifyForSigner>> | null = null;
    for (let signerIdx = 0; signerIdx < signerCount; signerIdx++) {
      let candidateRes: Awaited<ReturnType<typeof runVerifyForSigner>>;
      try {
        if (params.detachedDataBytes) {
          try {
            candidateRes = await runVerifyForSigner(
              signerIdx,
              toArrayBuffer(params.detachedDataBytes),
            );
            if (!candidateRes.signatureVerified) {
              const crlf = canonicalizeCrlfBytes(params.detachedDataBytes);
              candidateRes = await runVerifyForSigner(signerIdx, toArrayBuffer(crlf));
            }
          } catch {
            const crlf = canonicalizeCrlfBytes(params.detachedDataBytes);
            candidateRes = await runVerifyForSigner(signerIdx, toArrayBuffer(crlf));
          }
        } else {
          candidateRes = await runVerifyForSigner(signerIdx, undefined);
        }
      } catch {
        continue;
      }
      if (!verifyRes) verifyRes = candidateRes;
      if (candidateRes.signatureVerified) {
        const candCert = candidateRes.signerCertificate;
        const candEmails = candCert ? extractCertificateEmails(candCert) : [];
        if (candEmails.includes(normalizedSender)) {
          verifyRes = candidateRes;
          break;
        }
        verifyRes = candidateRes;
      }
    }

    if (!verifyRes) {
      return {
        verification: {
          status: "invalid",
          signerEmail: params.senderEmail,
          wkdMethod: "smime_cms",
          detail: "No verifiable CMS SignerInfo found",
        },
      };
    }

    const signerCert = verifyRes.signerCertificate;
    const thumbprint = signerCert
      ? await getCertificateThumbprintSha256(signerCert)
      : undefined;
    const certEmails = signerCert ? extractCertificateEmails(signerCert) : [];
    // security fix: reject email-less certificates (must explicitly list sender in SAN or Subject)
    const emailMatches =
      certEmails.length > 0 && certEmails.includes(normalizedSender);

    // Opportunistically cache verified sender S/MIME encryption cert in KV:
    // - Guards against dual-key enterprise S/MIME where signerCert is digitalSignature-only
    // - Allows annual renewal overwrite when the previously cached cert has expired
    if (verifyRes.signatureVerified && signerCert && emailMatches && params.kv) {
      let certToCache: pkijs.Certificate | undefined =
        isCertificateCurrentlyValid(signerCert) && certSupportsEncryption(signerCert)
          ? signerCert
          : undefined;

      if (!certToCache && signedData.certificates) {
        const intermediateCerts = signedData.certificates.filter(
          (c): c is pkijs.Certificate => c instanceof pkijs.Certificate,
        );
        for (const candidate of intermediateCerts) {
          const candEmails = extractCertificateEmails(candidate);
          if (
            candEmails.includes(normalizedSender) &&
            isCertificateCurrentlyValid(candidate) &&
            certSupportsEncryption(candidate)
          ) {
            if (checkChain && params.trustedCaCerts && params.trustedCaCerts.length > 0) {
              try {
                const chainEngine = new pkijs.CertificateChainValidationEngine({
                  trustedCerts: params.trustedCaCerts,
                  certs: [candidate, ...intermediateCerts.filter((c) => c !== candidate)],
                });
                const chainResult = await chainEngine.verify();
                if (!chainResult.result) {
                  continue;
                }
              } catch {
                continue;
              }
            }
            certToCache = candidate;
            break;
          }
        }
      }

      if (certToCache) {
        const cacheThumb = await getCertificateThumbprintSha256(certToCache);
        let allowOverwrite = true;
        if (!checkChain) {
          try {
            const existingPem = await params.kv.get(`smime-cert:${normalizedSender}`);
            if (existingPem) {
              const existingCert = parsePemCertificates(existingPem)[0];
              if (existingCert && isCertificateCurrentlyValid(existingCert)) {
                const existingThumb = await getCertificateThumbprintSha256(existingCert);
                if (cacheThumb && existingThumb !== cacheThumb) {
                  // Refuse mid-validity silent TOFU overwrite without trusted CA chain verification
                  allowOverwrite = false;
                }
              }
            }
          } catch {
            // Proceed with write if existing entry is unreadable
          }
        }
        if (allowOverwrite) {
          const remainingCertSecs = Math.max(
            60,
            Math.floor((certToCache.notAfter.value.getTime() - Date.now()) / 1000),
          );
          const cacheTtl = Math.max(60, Math.min(86400 * 90, remainingCertSecs));
          await params.kv
            .put(`smime-cert:${normalizedSender}`, certToPem(certToCache), {
              expirationTtl: cacheTtl,
            })
            .catch(() => {});
          await params.kv.delete(`smime-miss:${normalizedSender}`).catch(() => {});
        }
      }
    }

    let encapsulatedContentBytes: Uint8Array | undefined;
    if (signedData.encapContentInfo.eContent) {
      encapsulatedContentBytes = new Uint8Array(
        signedData.encapContentInfo.eContent.getValue(),
      );
    }

    if (!verifyRes.signatureVerified) {
      return {
        encapsulatedContentBytes,
        verification: {
          status: "invalid",
          fingerprint: thumbprint,
          signerEmail: params.senderEmail,
          wkdMethod: "smime_cms",
          detail: verifyRes.message || "S/MIME CMS signature verification failed",
        },
      };
    }

    if (!emailMatches) {
      return {
        encapsulatedContentBytes,
        verification: {
          status: "invalid",
          fingerprint: thumbprint,
          signerEmail: params.senderEmail,
          wkdMethod: "smime_cms",
          detail: `Certificate email(s) [${certEmails.join(", ")}] do not match sender ${normalizedSender}`,
        },
      };
    }

    return {
      encapsulatedContentBytes,
      verification: {
        status: "valid",
        fingerprint: thumbprint,
        signerEmail: params.senderEmail,
        wkdMethod: checkChain ? "smime_ca_verified" : "smime_cms_tofu",
      },
    };
  } catch (err) {
    return {
      verification: {
        status: "error",
        signerEmail: params.senderEmail,
        wkdMethod: "smime_cms",
        detail: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

/**
 * Decrypts and/or verifies an inbound RFC 8551 S/MIME email:
 *   - `application/pkcs7-mime` (`enveloped-data` + nested `signed-data` / `multipart/signed`)
 *   - `application/pkcs7-mime` (`signed-data` opaque)
 *   - `multipart/signed; protocol="application/pkcs7-signature"` (clear-signed)
 */
export async function decryptAndVerifyInboundSmime(params: {
  contentType: string;
  contentTransferEncoding?: string;
  bodyBytes: Uint8Array;
  senderEmail: string;
  recipientCert?: pkijs.Certificate;
  recipientPrivateKeyPkcs8?: ArrayBuffer;
  trustedCaCerts?: pkijs.Certificate[];
  kv?: KVNamespace;
}): Promise<InboundProcessResult> {
  const kind = detectSmimeKind(params.contentType);

  // Case 1: Clear-signed `multipart/signed; protocol="application/pkcs7-signature"`
  if (kind === "signed_multipart") {
    const parts = extractSmimeMultipartSignedParts(
      params.contentType,
      params.bodyBytes,
    );
    if (!parts) {
      return {
        decrypted: false,
        mode: "smime_signed_plaintext",
        protocol: "smime",
        verification: {
          status: "error",
          signerEmail: params.senderEmail,
          wkdMethod: "smime_cms",
          detail: "Malformed S/MIME multipart/signed structure",
        },
      };
    }
    const res = await verifyCmsSignedData({
      cmsDer: parts.signatureDer,
      detachedDataBytes: parts.signedEntityBytes,
      senderEmail: params.senderEmail,
      trustedCaCerts: params.trustedCaCerts,
      kv: params.kv,
    });
    return {
      decrypted: false,
      mode: "smime_signed_plaintext",
      protocol: "smime",
      verification: res.verification,
      plaintextEntityBytes: parts.signedEntityBytes,
    };
  }

  // Case 2: `application/pkcs7-mime` (enveloped-data or opaque signed-data)
  const cte = (params.contentTransferEncoding || "base64").trim().toLowerCase();
  const cmsDer =
    cte === "binary"
      ? params.bodyBytes
      : base64ToBytes(decoder.decode(params.bodyBytes));

  const contentInfo = pkijs.ContentInfo.fromBER(toArrayBuffer(cmsDer));

  // Case 2a: Opaque SignedData
  if (contentInfo.contentType === pkijs.ContentInfo.SIGNED_DATA) {
    const res = await verifyCmsSignedData({
      cmsDer,
      senderEmail: params.senderEmail,
      trustedCaCerts: params.trustedCaCerts,
      kv: params.kv,
    });
    return {
      decrypted: false,
      mode: "smime_signed_plaintext",
      protocol: "smime",
      verification: res.verification,
      plaintextEntityBytes: res.encapsulatedContentBytes,
    };
  }

  // Case 2b: EnvelopedData (encrypted)
  if (contentInfo.contentType === pkijs.ContentInfo.ENVELOPED_DATA) {
    if (!params.recipientCert || !params.recipientPrivateKeyPkcs8) {
      throw new Error(
        "Inbound S/MIME encrypted email received, but SMIME_CERT_PEM and SMIME_PRIVATE_KEY_PEM are not configured",
      );
    }

    const enveloped = new pkijs.EnvelopedData({ schema: contentInfo.content });
    let decryptedBuf: ArrayBuffer | null = null;
    let lastErr: unknown;

    // Iterate over all recipientInfos so multi-recipient S/MIME emails decrypt reliably
    for (let i = 0; i < enveloped.recipientInfos.length; i++) {
      try {
        decryptedBuf = await enveloped.decrypt(i, {
          recipientCertificate: params.recipientCert,
          recipientPrivateKey: params.recipientPrivateKeyPkcs8,
        });
        break;
      } catch (e) {
        lastErr = e;
      }
    }

    if (!decryptedBuf) {
      throw new Error(
        `Failed to decrypt S/MIME EnvelopedData for configured certificate: ${
          lastErr instanceof Error ? lastErr.message : String(lastErr)
        }`,
      );
    }

    const innerBytes = new Uint8Array(decryptedBuf);
    const innerSplit = splitRawEmailBytes(innerBytes);
    const innerCt = innerSplit.separator
      ? getHeaderValue(innerSplit.headerBytes, "content-type") || ""
      : "";
    const innerCte = innerSplit.separator
      ? getHeaderValue(innerSplit.headerBytes, "content-transfer-encoding") || ""
      : "";
    const innerSubject = innerSplit.separator
      ? getHeaderValue(innerSplit.headerBytes, "subject") || undefined
      : undefined;

    // Unwrap nested S/MIME signature inside the decrypted EnvelopedData!
    const nestedKind = detectSmimeKind(innerCt);
    if (nestedKind === "signed_multipart" && innerSplit.separator) {
      const parts = extractSmimeMultipartSignedParts(
        innerCt,
        innerSplit.bodyBytes,
      );
      if (parts) {
        const verified = await verifyCmsSignedData({
          cmsDer: parts.signatureDer,
          detachedDataBytes: parts.signedEntityBytes,
          senderEmail: params.senderEmail,
          trustedCaCerts: params.trustedCaCerts,
          kv: params.kv,
        });
        return {
          decrypted: true,
          mode: "smime_decrypted",
          protocol: "smime",
          verification: verified.verification,
          plaintextEntityBytes: parts.signedEntityBytes,
          restoredSubject: innerSubject,
        };
      }
    } else if (nestedKind === "signed_opaque" && innerSplit.separator) {
      const nestedDer =
        innerCte.trim().toLowerCase() === "binary"
          ? innerSplit.bodyBytes
          : base64ToBytes(decoder.decode(innerSplit.bodyBytes));
      const verified = await verifyCmsSignedData({
        cmsDer: nestedDer,
        senderEmail: params.senderEmail,
        trustedCaCerts: params.trustedCaCerts,
        kv: params.kv,
      });
      return {
        decrypted: true,
        mode: "smime_decrypted",
        protocol: "smime",
        verification: verified.verification,
        plaintextEntityBytes: verified.encapsulatedContentBytes ?? innerBytes,
        restoredSubject: innerSubject,
      };
    }

    return {
      decrypted: true,
      mode: "smime_decrypted",
      protocol: "smime",
      verification: {
        status: "unsigned",
        signerEmail: params.senderEmail,
        wkdMethod: "smime_cms",
      },
      plaintextEntityBytes: innerBytes,
      restoredSubject: innerSubject,
    };
  }

  if (
    kind === "compressed" ||
    contentInfo.contentType === "1.2.840.113549.1.9.16.1.9"
  ) {
    return {
      decrypted: false,
      mode: "passthrough",
      protocol: "smime",
      verification: {
        status: "error",
        signerEmail: params.senderEmail,
        wkdMethod: "smime_cms",
        detail: "S/MIME CMS CompressedData (RFC 3274) is not supported; passing through original payload",
      },
    };
  }

  throw new Error(
    `Unsupported CMS ContentInfo OID: ${contentInfo.contentType}`,
  );
}
