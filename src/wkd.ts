import * as openpgp from "openpgp";
import type {
  Env,
  KeyDiscoveryMethod,
  RecipientRouteConfig,
  WkdLookupResult,
} from "./types.js";

/**
 * Z-Base-32 alphabet per draft-koch-openpgp-webkey-service (RFC 6189 / Phil Zimmermann).
 */
const ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769";

export const DEFAULT_KEY_DISCOVERY_ORDER = [
  "wkd",
  "dane",
  "keys_openpgp_org",
  "mailvelope",
  "proton_hkp",
  "ubuntu_hkp",
  "autocrypt_cache",
] as const;

export type DiscoverySource = (typeof DEFAULT_KEY_DISCOVERY_ORDER)[number];

/**
 * Encodes a byte array into Z-Base-32 (used for OpenPGP WKD SHA-1 hashes).
 */
export function zBase32Encode(bytes: Uint8Array): string {
  let output = "";
  let buffer = 0;
  let bitsLeft = 0;

  for (let i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | bytes[i];
    bitsLeft += 8;
    while (bitsLeft >= 5) {
      bitsLeft -= 5;
      output += ZBASE32_ALPHABET[(buffer >>> bitsLeft) & 0x1f];
    }
  }

  if (bitsLeft > 0) {
    output += ZBASE32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1f];
  }

  return output;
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

function decodeBase64ToBytes(b64: string): Uint8Array | null {
  try {
    const clean = b64.replace(/\s+/g, "");
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * Splits an email address into normalized local-part (lowercased per WKD spec) and domain.
 */
export function parseEmailAddress(email: string): {
  localPart: string;
  domain: string;
  normalized: string;
} | null {
  const trimmed = email.trim();
  const angleMatch = trimmed.match(/<([^<>\s]+@[^<>\s]+)>/);
  const bare = angleMatch ? angleMatch[1] : trimmed;
  const atIdx = bare.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === bare.length - 1) {
    return null;
  }
  const localPart = bare.slice(0, atIdx).toLowerCase();
  const domain = bare.slice(atIdx + 1).toLowerCase();
  return {
    localPart,
    domain,
    normalized: `${localPart}@${domain}`,
  };
}

/**
 * Computes the 32-character Z-Base-32 SHA-1 WKD hash of the lowercased local-part.
 */
export async function computeWkdHash(localPart: string): Promise<string> {
  const data = new TextEncoder().encode(localPart.toLowerCase());
  const digest = await crypto.subtle.digest("SHA-1", data);
  return zBase32Encode(new Uint8Array(digest));
}

/**
 * Computes the 56-character hex SHA-256 (first 28 octets) DANE OPENPGPKEY owner label per RFC 7929 Section 3.
 */
export async function computeDaneOpenPgpKeyName(
  email: string,
): Promise<string | null> {
  const parsed = parseEmailAddress(email);
  if (!parsed) return null;
  const data = new TextEncoder().encode(parsed.localPart);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  const truncated = digest.subarray(0, 28);
  return `${bytesToHex(truncated)}._openpgpkey.${parsed.domain}`;
}

/**
 * Builds both the Advanced and Direct WKD lookup URLs per draft-koch-openpgp-webkey-service.
 */
export async function buildWkdUrls(email: string): Promise<{
  advancedUrl: string;
  directUrl: string;
  hash: string;
  localPart: string;
  domain: string;
} | null> {
  const parsed = parseEmailAddress(email);
  if (!parsed) return null;

  const hash = await computeWkdHash(parsed.localPart);
  const encodedLocal = encodeURIComponent(parsed.localPart);

  return {
    advancedUrl: `https://openpgpkey.${parsed.domain}/.well-known/openpgpkey/${parsed.domain}/hu/${hash}?l=${encodedLocal}`,
    directUrl: `https://${parsed.domain}/.well-known/openpgpkey/hu/${hash}?l=${encodedLocal}`,
    hash,
    localPart: parsed.localPart,
    domain: parsed.domain,
  };
}

/**
 * Parses an RFC/Autocrypt Level 1 header (`Autocrypt: addr=...; keydata=...`)
 * and returns the normalized email + validated binary OpenPGP public key.
 */
export async function parseAutocryptHeader(
  headerValue: string,
): Promise<{ email: string; publicKeyBytes: Uint8Array } | null> {
  if (!headerValue) return null;
  const addrMatch = headerValue.match(/(?:^|;)\s*addr\s*=\s*([^;\s]+)/i);
  const keyMatch = headerValue.match(/(?:^|;)\s*keydata\s*=\s*([A-Za-z0-9+/=\s]+)/i);
  if (!addrMatch || !keyMatch) return null;

  const parsed = parseEmailAddress(addrMatch[1]);
  if (!parsed) return null;

  const rawBytes = decodeBase64ToBytes(keyMatch[1]);
  if (!rawBytes) return null;

  const validated = await validateOpenPgpKeyBytes(rawBytes);
  if (!validated) return null;

  return { email: parsed.normalized, publicKeyBytes: validated };
}

/**
 * Opportunistically caches a sender's Autocrypt public key from inbound headers into KV.
 */
export async function cacheAutocryptKeyFromHeaders(
  headers: Headers,
  expectedSenderEmail: string,
  kv?: KVNamespace,
  ttlSeconds = 86400 * 30,
  allowTofuOverwrite = false,
): Promise<boolean> {
  if (!kv) return false;
  const autocryptHeader = headers.get("autocrypt");
  if (!autocryptHeader) return false;

  const parsed = await parseAutocryptHeader(autocryptHeader);
  if (!parsed) return false;

  const expected = parseEmailAddress(expectedSenderEmail)?.normalized;
  if (expected && parsed.email !== expected) {
    return false;
  }

  // Reject expired, revoked, or signing-only keys before writing to autocrypt cache
  const usableKeyBytes = await validateOpenPgpKeyBytes(
    parsed.publicKeyBytes,
    undefined,
    true,
  );
  if (!usableKeyBytes) {
    return false;
  }

  // TOFU guard: do not silently replace an existing still-valid Autocrypt key with a different fingerprint
  if (!allowTofuOverwrite) {
    try {
      const existingBuf = await kv.get(`autocrypt:${parsed.email}`, "arrayBuffer");
      if (existingBuf && existingBuf.byteLength > 0) {
        const existingValid = await validateOpenPgpKeyBytes(
          new Uint8Array(existingBuf),
          undefined,
          true,
        );
        if (existingValid) {
          const [oldKey, newKey] = await Promise.all([
            openpgp.readKey({ binaryKey: existingValid }),
            openpgp.readKey({ binaryKey: parsed.publicKeyBytes }),
          ]);
          if (oldKey.getFingerprint() !== newKey.getFingerprint()) {
            return false;
          }
        }
      }
    } catch {
      // Fall through if existing entry cannot be parsed
    }
  }

  await kv
    .put(
      `autocrypt:${parsed.email}`,
      parsed.publicKeyBytes.buffer.slice(
        parsed.publicKeyBytes.byteOffset,
        parsed.publicKeyBytes.byteOffset + parsed.publicKeyBytes.byteLength,
      ) as ArrayBuffer,
      { expirationTtl: Math.max(300, ttlSeconds) },
    )
    .catch(() => {
      // Non-fatal cache write failure
    });
  await kv.delete(`wkd-miss:${parsed.email}`).catch(() => {});
  return true;
}

/**
 * Validates that fetched bytes contain a parseable OpenPGP public key.
 * When `requireMatchingEmail` is provided (for unverified HKP pools), verifies
 * that at least one User ID on the key matches that email address.
 */
async function validateOpenPgpKeyBytes(
  rawBytes: Uint8Array,
  requireMatchingEmail?: string,
  checkUsability = false,
): Promise<Uint8Array | null> {
  if (rawBytes.byteLength === 0) return null;

  let key: openpgp.Key | null = null;
  try {
    key = await openpgp.readKey({ binaryKey: rawBytes });
  } catch {
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
      if (text.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
        key = await openpgp.readKey({ armoredKey: text });
      }
    } catch {
      return null;
    }
  }

  if (!key) return null;

  if (requireMatchingEmail) {
    const target = requireMatchingEmail.toLowerCase();
    const uids = key.getUserIDs();
    const matches = uids.some((uid) => {
      const parsed = parseEmailAddress(uid);
      return parsed?.normalized === target;
    });
    if (!matches) {
      return null;
    }
  }

  if (checkUsability) {
    try {
      if (await key.isRevoked()) {
        return null;
      }
      const exp = await key.getExpirationTime();
      if (exp instanceof Date && exp.getTime() < Date.now()) {
        return null;
      }
      const encSubkey = await key.getEncryptionKey().catch(() => null);
      if (!encSubkey) {
        return null;
      }
    } catch {
      return null;
    }
  }

  return key.write();
}

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  return fetchFn(url, {
    ...init,
    signal: controller.signal,
  }).finally(() => clearTimeout(timeoutId));
}

/**
 * Bounded HTTPS-only redirect follower (max 2 hops) preventing protocol downgrade
 * or cross-scheme SSRF while preserving legitimate 301/302 WKD/keyserver redirects.
 */
async function fetchWithHttpsRedirects(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  maxRedirects = 2,
): Promise<Response> {
  let currentUrl = url;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const res = await fetchWithTimeout(
      fetchFn,
      currentUrl,
      { ...init, redirect: "manual" },
      timeoutMs,
    );
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc || hop === maxRedirects) {
        return res;
      }
      const nextUrl = new URL(loc, currentUrl);
      if (nextUrl.protocol !== "https:") {
        throw new Error(`Refusing non-HTTPS redirect to ${nextUrl.protocol}`);
      }
      currentUrl = nextUrl.toString();
      continue;
    }
    return res;
  }
  throw new Error("Exceeded redirect limit");
}

type SourceLookupOutcome =
  | { status: "found"; method: KeyDiscoveryMethod; url?: string; publicKeyBytes: Uint8Array }
  | { status: "not_found" }
  | { status: "transient_error" };

function isTransientHttpStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

/**
 * Parses Cloudflare DoH JSON OPENPGPKEY (TYPE61) RDATA:
 *   - RFC 3597 generic format: `\# <byteLen> <hex bytes...>`
 *   - Or raw base64 string (some DoH resolvers)
 */
function parseDaneOpenPgpKeyRdata(rdata: string): Uint8Array | null {
  const trimmed = rdata.trim();
  const genericMatch = trimmed.match(/^\\#\s+\d+\s+([0-9a-fA-F\s]+)$/);
  if (genericMatch) {
    return hexToBytes(genericMatch[1]);
  }
  return decodeBase64ToBytes(trimmed);
}

/**
 * Queries DANE OPENPGPKEY (RFC 7929, TYPE61) via Cloudflare DNS-over-HTTPS.
 */
async function lookupViaDane(
  email: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  requireDnssec: boolean,
  checkUsability: boolean,
): Promise<SourceLookupOutcome> {
  const ownerName = await computeDaneOpenPgpKeyName(email);
  if (!ownerName) return { status: "not_found" };

  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(ownerName)}&type=OPENPGPKEY`;
  try {
    const res = await fetchWithHttpsRedirects(
      fetchFn,
      url,
      {
        method: "GET",
        headers: { Accept: "application/dns-json" },
      },
      timeoutMs,
    );
    if (!res.ok) {
      return isTransientHttpStatus(res.status)
        ? { status: "transient_error" }
        : { status: "not_found" };
    }

    const json = (await res.json()) as {
      Status?: number;
      AD?: boolean;
      Answer?: Array<{ type?: number; data?: string }>;
    };

    if (json.Status === 2) return { status: "transient_error" };
    if (json.Status !== 0 || !Array.isArray(json.Answer)) return { status: "not_found" };
    if (requireDnssec && json.AD !== true) return { status: "not_found" };

    for (const answer of json.Answer) {
      if (answer.type !== 61 || !answer.data) continue;
      const decoded = parseDaneOpenPgpKeyRdata(answer.data);
      if (!decoded) continue;
      const validated = await validateOpenPgpKeyBytes(decoded, undefined, checkUsability);
      if (validated) {
        return { status: "found", method: "dane", publicKeyBytes: validated, url };
      }
    }
  } catch {
    return { status: "transient_error" };
  }
  return { status: "not_found" };
}

/**
 * Queries keys.openpgp.org Verifying Keyserver (VKS) by verified email.
 */
async function lookupViaKeysOpenPgpOrg(
  email: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  checkUsability: boolean,
): Promise<SourceLookupOutcome> {
  const url = `https://keys.openpgp.org/vks/v1/by-email/${encodeURIComponent(email)}`;
  try {
    const res = await fetchWithHttpsRedirects(
      fetchFn,
      url,
      {
        method: "GET",
        headers: { Accept: "application/pgp-keys, application/octet-stream, text/plain" },
      },
      timeoutMs,
    );
    if (!res.ok) {
      return isTransientHttpStatus(res.status)
        ? { status: "transient_error" }
        : { status: "not_found" };
    }
    const rawBytes = new Uint8Array(await res.arrayBuffer());
    const validated = await validateOpenPgpKeyBytes(rawBytes, undefined, checkUsability);
    if (validated) {
      return { status: "found", method: "keys_openpgp_org", publicKeyBytes: validated, url };
    }
  } catch {
    return { status: "transient_error" };
  }
  return { status: "not_found" };
}

/**
 * Queries Mailvelope Key Server JSON API (email-verified keys).
 */
async function lookupViaMailvelope(
  email: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  checkUsability: boolean,
): Promise<SourceLookupOutcome> {
  const url = `https://keys.mailvelope.com/api/v1/key?email=${encodeURIComponent(email)}`;
  try {
    const res = await fetchWithHttpsRedirects(
      fetchFn,
      url,
      {
        method: "GET",
        headers: { Accept: "application/json" },
      },
      timeoutMs,
    );
    if (!res.ok) {
      return isTransientHttpStatus(res.status)
        ? { status: "transient_error" }
        : { status: "not_found" };
    }
    const json = (await res.json()) as { publicKeyArmored?: string };
    if (!json.publicKeyArmored) return { status: "not_found" };
    const validated = await validateOpenPgpKeyBytes(
      new TextEncoder().encode(json.publicKeyArmored),
      undefined,
      checkUsability,
    );
    if (validated) {
      return { status: "found", method: "mailvelope", publicKeyBytes: validated, url };
    }
  } catch {
    return { status: "transient_error" };
  }
  return { status: "not_found" };
}

/**
 * Queries an HKP keyserver (Proton Mail API or Ubuntu keyserver) with strict User ID email matching.
 */
async function lookupViaHkp(
  baseUrl: string,
  method: "proton_hkp" | "ubuntu_hkp",
  email: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  requireUidMatch: boolean,
  checkUsability: boolean,
): Promise<SourceLookupOutcome> {
  const url = `${baseUrl}?op=get&options=mr&search=${encodeURIComponent(email)}`;
  try {
    const res = await fetchWithHttpsRedirects(
      fetchFn,
      url,
      {
        method: "GET",
        headers: { Accept: "application/pgp-keys, text/plain" },
      },
      timeoutMs,
    );
    if (!res.ok) {
      return isTransientHttpStatus(res.status)
        ? { status: "transient_error" }
        : { status: "not_found" };
    }
    const rawBytes = new Uint8Array(await res.arrayBuffer());
    const validated = await validateOpenPgpKeyBytes(
      rawBytes,
      requireUidMatch ? email : undefined,
      checkUsability,
    );
    if (validated) {
      return { status: "found", method, publicKeyBytes: validated, url };
    }
  } catch {
    return { status: "transient_error" };
  }
  return { status: "not_found" };
}

export interface WkdLookupOptions {
  kv?: KVNamespace;
  cacheTtlSeconds?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  /** Ordered list of discovery sources; defaults to DEFAULT_KEY_DISCOVERY_ORDER */
  discoveryOrder?: string[];
  /** Require DNSSEC AD=true for DANE OPENPGPKEY records (default: true) */
  daneRequireDnssec?: boolean;
  /** Short TTL in seconds for negative-cache misses (`wkd-miss:<email>`, default: 900) */
  negativeCacheTtlSeconds?: number;
  /** When true (outbound encryption), rejects revoked, expired, or non-encrypting keys */
  checkUsability?: boolean;
}

export function parseDiscoveryOrder(raw?: string): DiscoverySource[] {
  if (!raw || !raw.trim()) {
    return [...DEFAULT_KEY_DISCOVERY_ORDER];
  }
  const allowed = new Set<string>(DEFAULT_KEY_DISCOVERY_ORDER);
  const parsed = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s): s is DiscoverySource => allowed.has(s));
  return parsed.length > 0 ? parsed : [...DEFAULT_KEY_DISCOVERY_ORDER];
}

/**
 * Discovers an arbitrary sender/recipient's OpenPGP public key across all configured methods:
 *   1. KV pinned override (`key:<email>`)
 *   2. KV cache (`wkd:<email>`)
 *   3. WKD (Advanced -> Direct)
 *   4. DANE OPENPGPKEY (RFC 7929 via Cloudflare DoH)
 *   5. keys.openpgp.org (VKS email-verified)
 *   6. Mailvelope Key Server (email-verified)
 *   7. Proton Mail Public Key API (HKP)
 *   8. Ubuntu Keyserver (HKP with exact UID email verification)
 *   9. Autocrypt KV cache (`autocrypt:<email>` harvested from inbound headers)
 */
export async function discoverPublicKeyViaWkd(
  email: string,
  options: WkdLookupOptions = {},
): Promise<WkdLookupResult> {
  const urls = await buildWkdUrls(email);
  if (!urls) {
    return { status: "error", error: `Invalid email address: ${email}` };
  }

  const normalizedEmail = `${urls.localPart}@${urls.domain}`;
  const cacheKey = `wkd:${normalizedEmail}`;
  const pinnedKey = `key:${normalizedEmail}`;
  const missKey = `wkd-miss:${normalizedEmail}`;
  const ttl = Math.max(60, options.cacheTtlSeconds ?? 3600);
  const negTtl = Math.max(60, options.negativeCacheTtlSeconds ?? 900);
  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 2500;
  const requireDnssec = options.daneRequireDnssec ?? true;
  const checkUsability = options.checkUsability ?? false;
  const sources =
    options.discoveryOrder && options.discoveryOrder.length > 0
      ? options.discoveryOrder
      : [...DEFAULT_KEY_DISCOVERY_ORDER];

  // 1. Check KV pinned override (`key:<email>`), KV cache (`wkd:<email>`), and negative miss cache (`wkd-miss:<email>`)
  if (options.kv) {
    try {
      const pinned = await options.kv.get(pinnedKey, "arrayBuffer");
      if (pinned && pinned.byteLength > 0) {
        const validated = await validateOpenPgpKeyBytes(
          new Uint8Array(pinned),
          undefined,
          checkUsability,
        );
        if (validated) {
          return {
            status: "found",
            method: "kv_override",
            publicKeyBytes: validated,
          };
        }
      }

      const cached = await options.kv.get(cacheKey, "arrayBuffer");
      if (cached && cached.byteLength > 0) {
        const validated = await validateOpenPgpKeyBytes(
          new Uint8Array(cached),
          undefined,
          checkUsability,
        );
        if (validated) {
          return {
            status: "found",
            method: "kv_cache",
            publicKeyBytes: validated,
          };
        }
      }

      const missSentinel = await options.kv.get(missKey);
      if (missSentinel === "0") {
        return { status: "not_found" };
      }
    } catch {
      // Ignore cache read failures and fall through to live discovery
    }
  }

  const saveToCache = async (bytes: Uint8Array): Promise<void> => {
    if (!options.kv) return;
    await options.kv
      .put(
        cacheKey,
        bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
        { expirationTtl: ttl },
      )
      .catch(() => {});
    await options.kv.delete?.(missKey)?.catch(() => {});
  };

  const runSingleSource = async (
    source: DiscoverySource,
  ): Promise<SourceLookupOutcome> => {
    if (source === "wkd") {
      const candidates: Array<{ method: "advanced" | "direct"; url: string }> = [
        { method: "advanced", url: urls.advancedUrl },
        { method: "direct", url: urls.directUrl },
      ];
      let sawTransient = false;
      for (const candidate of candidates) {
        try {
          const response = await fetchWithHttpsRedirects(
            fetchFn,
            candidate.url,
            {
              method: "GET",
              headers: { Accept: "application/octet-stream" },
            },
            timeoutMs,
          );
          if (!response.ok) {
            if (isTransientHttpStatus(response.status)) sawTransient = true;
            continue;
          }
          const rawBytes = new Uint8Array(await response.arrayBuffer());
          const validated = await validateOpenPgpKeyBytes(
            rawBytes,
            undefined,
            checkUsability,
          );
          if (!validated) continue;
          return {
            status: "found",
            method: candidate.method,
            url: candidate.url,
            publicKeyBytes: validated,
          };
        } catch {
          sawTransient = true;
          continue;
        }
      }
      return sawTransient ? { status: "transient_error" } : { status: "not_found" };
    }
    if (source === "dane") {
      return lookupViaDane(
        normalizedEmail,
        fetchFn,
        timeoutMs,
        requireDnssec,
        checkUsability,
      );
    }
    if (source === "keys_openpgp_org") {
      return lookupViaKeysOpenPgpOrg(
        normalizedEmail,
        fetchFn,
        timeoutMs,
        checkUsability,
      );
    }
    if (source === "mailvelope") {
      return lookupViaMailvelope(normalizedEmail, fetchFn, timeoutMs, checkUsability);
    }
    if (source === "proton_hkp") {
      return lookupViaHkp(
        "https://mail-api.proton.me/pks/lookup",
        "proton_hkp",
        normalizedEmail,
        fetchFn,
        timeoutMs,
        true,
        checkUsability,
      );
    }
    if (source === "ubuntu_hkp") {
      return lookupViaHkp(
        "https://keyserver.ubuntu.com/pks/lookup",
        "ubuntu_hkp",
        normalizedEmail,
        fetchFn,
        timeoutMs,
        true,
        checkUsability,
      );
    }
    if (source === "autocrypt_cache" && options.kv) {
      try {
        const ac = await options.kv.get(
          `autocrypt:${normalizedEmail}`,
          "arrayBuffer",
        );
        if (ac && ac.byteLength > 0) {
          const validated = await validateOpenPgpKeyBytes(
            new Uint8Array(ac),
            undefined,
            checkUsability,
          );
          if (validated) {
            return {
              status: "found",
              method: "autocrypt_cache" as KeyDiscoveryMethod,
              publicKeyBytes: validated,
            };
          }
        }
      } catch {
        return { status: "transient_error" };
      }
    }
    return { status: "not_found" };
  };

  let hadTransientError = false;

  // Stage 1 (Fast Tier): race authoritative sources in parallel, preserving `sources` priority
  const fastSet = new Set<DiscoverySource>([
    "wkd",
    "dane",
    "keys_openpgp_org",
  ]);
  const fastSources = sources.filter((s): s is DiscoverySource => fastSet.has(s as DiscoverySource));
  const slowSources = sources.filter(
    (s): s is DiscoverySource => !fastSet.has(s as DiscoverySource) && s !== "autocrypt_cache",
  );
  const includeAutocrypt = sources.includes("autocrypt_cache" as DiscoverySource);

  if (fastSources.length > 0) {
    const fastResults = await Promise.all(
      fastSources.map((s) =>
        runSingleSource(s).catch((): SourceLookupOutcome => ({ status: "transient_error" })),
      ),
    );
    for (const res of fastResults) {
      if (res.status === "transient_error") hadTransientError = true;
      if (res.status === "found") {
        await saveToCache(res.publicKeyBytes);
        return res;
      }
    }
  }

  // Stage 2 (Fallback Tier): check local autocrypt cache alongside parallel HKP keyservers
  if (slowSources.length > 0 || includeAutocrypt) {
    const stage2Sources: DiscoverySource[] = [
      ...slowSources,
      ...(includeAutocrypt ? (["autocrypt_cache"] as DiscoverySource[]) : []),
    ];
    const stage2Results = await Promise.all(
      stage2Sources.map((s) =>
        runSingleSource(s).catch((): SourceLookupOutcome => ({ status: "transient_error" })),
      ),
    );
    for (const res of stage2Results) {
      if (res.status === "transient_error") hadTransientError = true;
      if (res.status === "found") {
        // Never promote unverified ubuntu_hkp or autocrypt_cache hits into authoritative wkd:<email> cache
        if (res.method !== "autocrypt_cache" && res.method !== "ubuntu_hkp") {
          await saveToCache(res.publicKeyBytes);
        }
        return res;
      }
    }
  }

  // Record short-TTL negative cache sentinel ONLY when zero sources hit transient errors
  if (options.kv && !hadTransientError) {
    await options.kv
      .put(missKey, "0", { expirationTtl: negTtl })
      .catch(() => {});
  }

  return { status: "not_found" };
}

/**
 * Serves your own domain's WKD endpoints (both Advanced and Direct paths + policy)
 * so external senders can auto-discover your public key.
 */
export interface CachedPublicKeyInfo {
  raw: string;
  key: openpgp.Key;
  binary: Uint8Array;
  fingerprint: string;
  userIds: string[];
  expirationDate: Date | null;
  revoked: boolean;
  wkdHashes: Set<string>;
  wkdHashesByDomain: Map<string, Set<string>>;
}

let cachedPublicKeyInfo: CachedPublicKeyInfo | null = null;

/**
 * Isolate-level memoization for the Worker's own PGP_PUBLIC_KEY secret.
 * Avoids re-parsing OpenPGP packets and SHA-1 Z-Base-32 hashes on every WKD/Autocrypt/health call.
 */
export async function getCachedPublicKeyInfo(
  armoredKey: string,
): Promise<CachedPublicKeyInfo> {
  if (cachedPublicKeyInfo && cachedPublicKeyInfo.raw === armoredKey) {
    return cachedPublicKeyInfo;
  }
  const key = await openpgp.readKey({ armoredKey });
  const binary = key.write();
  const fingerprint = key.getFingerprint().toUpperCase();
  const userIds = key.getUserIDs();
  const primaryExp = await key.getExpirationTime().catch(() => null);
  const encSubkey = await key.getEncryptionKey().catch(() => null);
  const subkeyExp = encSubkey
    ? await encSubkey.getExpirationTime().catch(() => null)
    : null;
  let expirationDate: Date | null = primaryExp instanceof Date ? primaryExp : null;
  if (
    subkeyExp instanceof Date &&
    (!expirationDate || subkeyExp.getTime() < expirationDate.getTime())
  ) {
    expirationDate = subkeyExp;
  }
  const revoked = await key.isRevoked().catch(() => false);
  const wkdHashes = new Set<string>();
  const wkdHashesByDomain = new Map<string, Set<string>>();
  for (const uid of userIds) {
    const parsed = parseEmailAddress(uid);
    if (!parsed) continue;
    const h = await computeWkdHash(parsed.localPart);
    wkdHashes.add(h);
    let set = wkdHashesByDomain.get(parsed.domain);
    if (!set) {
      set = new Set<string>();
      wkdHashesByDomain.set(parsed.domain, set);
    }
    set.add(h);
  }
  cachedPublicKeyInfo = {
    raw: armoredKey,
    key,
    binary,
    fingerprint,
    userIds,
    expirationDate,
    revoked,
    wkdHashes,
    wkdHashesByDomain,
  };
  return cachedPublicKeyInfo;
}

/**
 * Builds an RFC Autocrypt-Gossip header line for encrypted group threads:
 *   `Autocrypt-Gossip: addr=<peerEmail>; keydata=<base64>`
 * Returns null if binary key exceeds 10 KiB.
 */
function encodeFoldedBase64(bytes: Uint8Array, lineWidth = 74): string {
  let binStr = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binStr += String.fromCharCode(bytes[i]);
  }
  const b64 = btoa(binStr);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += lineWidth) {
    lines.push(b64.slice(i, i + lineWidth));
  }
  return lines.join("\r\n ");
}

export function buildAutocryptGossipHeader(
  peerEmail: string,
  publicKeyBytes: Uint8Array,
): string | null {
  if (publicKeyBytes.byteLength === 0 || publicKeyBytes.byteLength > 10240) {
    return null;
  }
  const cleanAddr = parseEmailAddress(peerEmail)?.normalized ?? peerEmail.trim().toLowerCase();
  return `Autocrypt-Gossip: addr=${cleanAddr}; keydata=\r\n ${encodeFoldedBase64(publicKeyBytes)}`;
}

/**
 * Builds an RFC Autocrypt Level 1 header value folded at 76 chars per RFC 5322:
 *   `addr=<fromEmail>; prefer-encrypt=mutual; keydata=<base64>`
 * Returns null if keydata exceeds 10 KiB to stay safely within SMTP header size limits.
 */
export async function buildOutboundAutocryptHeader(
  fromEmail: string,
  publicKeyArmored: string,
  preferEncrypt: "mutual" | "nopreference" = "mutual",
): Promise<string | null> {
  try {
    const info = await getCachedPublicKeyInfo(publicKeyArmored);
    if (info.binary.byteLength === 0 || info.binary.byteLength > 10240) {
      return null;
    }
    const cleanAddr = parseEmailAddress(fromEmail)?.normalized ?? fromEmail.trim().toLowerCase();
    return `addr=${cleanAddr}; prefer-encrypt=${preferEncrypt}; keydata=\r\n ${encodeFoldedBase64(info.binary)}`;
  } catch {
    return null;
  }
}

export async function handleWkdServerRequest(
  request: Request,
  env: Env,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "public, max-age=3600",
  };

  if (
    path === "/.well-known/openpgpkey/policy" ||
    /^\/\.well-known\/openpgpkey\/[^/]+\/policy$/.test(path)
  ) {
    return new Response("", {
      status: 200,
      headers: {
        ...corsHeaders,
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  const directMatch = path.match(/^\/\.well-known\/openpgpkey\/hu\/([a-z0-9]{32})$/);
  const advancedMatch = path.match(
    /^\/\.well-known\/openpgpkey\/([^/]+)\/hu\/([a-z0-9]{32})$/,
  );

  const requestedHash = advancedMatch?.[2] ?? directMatch?.[1];
  const hostDomain = url.hostname.toLowerCase().replace(/^openpgpkey\./, "");
  const requestedDomain = (
    advancedMatch?.[1] ??
    (hostDomain && hostDomain !== "localhost" ? hostDomain : env.RELAY_DOMAIN)
  ).toLowerCase();

  if (!requestedHash) {
    return new Response("Not Found", { status: 404, headers: corsHeaders });
  }

  if (env.PGP_ROUTING_KV) {
    try {
      const localParam = url.searchParams.get("l")?.toLowerCase();
      let routeKey: string | null = null;
      if (localParam) {
        const computed = await computeWkdHash(localParam);
        if (computed === requestedHash) {
          routeKey = `route:${localParam}@${requestedDomain}`;
        }
      }
      if (!routeKey) {
        const mappedEmail = await env.PGP_ROUTING_KV.get(
          `wkd-hash:${requestedDomain}:${requestedHash}`,
        );
        const parsedMapped = mappedEmail ? parseEmailAddress(mappedEmail) : null;
        if (
          parsedMapped &&
          parsedMapped.domain === requestedDomain &&
          (await computeWkdHash(parsedMapped.localPart)) === requestedHash
        ) {
          routeKey = `route:${parsedMapped.normalized}`;
        }
      }
      if (routeKey) {
        const route = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
          routeKey,
          "json",
        );
        if (route?.publicKeyArmored) {
          const key = await openpgp.readKey({ armoredKey: route.publicKeyArmored });
          const bin = key.write();
          return new Response(
            bin.buffer.slice(bin.byteOffset, bin.byteOffset + bin.byteLength) as ArrayBuffer,
            {
              status: 200,
              headers: {
                ...corsHeaders,
                "Content-Type": "application/octet-stream",
              },
            },
          );
        }
      }
    } catch {
      return new Response("Internal Key Error", { status: 500, headers: corsHeaders });
    }
  }

  if (env.PGP_PUBLIC_KEY) {
    try {
      const info = await getCachedPublicKeyInfo(env.PGP_PUBLIC_KEY);
      const domainHashes = info.wkdHashesByDomain.get(requestedDomain);
      const isMultiDomain = Boolean(env.RELAY_DOMAINS_JSON);
      const hashMatched = isMultiDomain
        ? Boolean(domainHashes?.has(requestedHash))
        : Boolean(domainHashes?.has(requestedHash) || info.wkdHashes.has(requestedHash));
      if (hashMatched) {
        return new Response(
          info.binary.buffer.slice(
            info.binary.byteOffset,
            info.binary.byteOffset + info.binary.byteLength,
          ) as ArrayBuffer,
          {
            status: 200,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/octet-stream",
            },
          },
        );
      }
    } catch {
      return new Response("Internal Key Error", { status: 500, headers: corsHeaders });
    }
  }

  return new Response("Key Not Found", { status: 404, headers: corsHeaders });
}
