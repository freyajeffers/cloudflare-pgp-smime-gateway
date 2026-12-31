import * as openpgp from "openpgp";
import type { Env, RecipientRouteConfig, WkdLookupResult } from "./types.js";

/**
 * Z-Base-32 alphabet per draft-koch-openpgp-webkey-service (RFC 6189 / Phil Zimmermann).
 */
const ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769";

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

/**
 * Splits an email address into normalized local-part (lowercased per WKD spec) and domain.
 */
export function parseEmailAddress(email: string): {
  localPart: string;
  domain: string;
  normalized: string;
} | null {
  const trimmed = email.trim();
  // Extract bare address if wrapped in angle brackets like "Name <user@example.com>"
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
 * Validates that fetched WKD bytes contain a parseable OpenPGP public key.
 * Returns normalized binary key bytes.
 */
async function validateOpenPgpKeyBytes(
  rawBytes: Uint8Array,
): Promise<Uint8Array | null> {
  if (rawBytes.byteLength === 0) return null;
  try {
    const key = await openpgp.readKey({ binaryKey: rawBytes });
    return key.write();
  } catch {
    // Some non-compliant servers return ASCII-armored keys; accept gracefully and normalize to binary.
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
      if (text.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
        const key = await openpgp.readKey({ armoredKey: text });
        return key.write();
      }
    } catch {
      // Not a valid OpenPGP key
    }
    return null;
  }
}

export interface WkdLookupOptions {
  kv?: KVNamespace;
  cacheTtlSeconds?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/**
 * Discovers an arbitrary sender/recipient's OpenPGP public key via WKD
 * (tries KV cache -> Advanced method -> Direct method).
 */
export async function discoverPublicKeyViaWkd(
  email: string,
  options: WkdLookupOptions = {},
): Promise<WkdLookupResult> {
  const urls = await buildWkdUrls(email);
  if (!urls) {
    return { status: "error", error: `Invalid email address: ${email}` };
  }

  const cacheKey = `wkd:${urls.localPart}@${urls.domain}`;
  const ttl = Math.max(60, options.cacheTtlSeconds ?? 3600);
  const fetchFn = options.fetchImpl ?? fetch;

  // 1. Check KV cache first
  if (options.kv) {
    try {
      const cached = await options.kv.get(cacheKey, "arrayBuffer");
      if (cached && cached.byteLength > 0) {
        return {
          status: "found",
          method: "kv_cache",
          publicKeyBytes: new Uint8Array(cached),
        };
      }
    } catch {
      // Ignore cache read failures and fall through to live WKD
    }
  }

  // 2. Try Advanced WKD first, then Direct WKD
  const candidates: Array<{ method: "advanced" | "direct"; url: string }> = [
    { method: "advanced", url: urls.advancedUrl },
    { method: "direct", url: urls.directUrl },
  ];

  for (const candidate of candidates) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(
        () => controller.abort(),
        options.timeoutMs ?? 5000,
      );

      const response = await fetchFn(candidate.url, {
        method: "GET",
        redirect: "follow",
        headers: {
          Accept: "application/octet-stream",
        },
        signal: controller.signal,
      }).finally(() => clearTimeout(timeoutId));

      if (!response.ok) {
        continue;
      }

      const rawBytes = new Uint8Array(await response.arrayBuffer());
      const validated = await validateOpenPgpKeyBytes(rawBytes);
      if (!validated) {
        continue;
      }

      if (options.kv) {
        await options.kv
          .put(cacheKey, validated.buffer.slice(validated.byteOffset, validated.byteOffset + validated.byteLength), {
            expirationTtl: ttl,
          })
          .catch(() => {
            // Non-fatal cache write error
          });
      }

      return {
        status: "found",
        method: candidate.method,
        url: candidate.url,
        publicKeyBytes: validated,
      };
    } catch {
      // Network/DNS/TLS error on Advanced method is expected when openpgpkey.<domain> doesn't exist;
      // fall through to Direct method.
      continue;
    }
  }

  return { status: "not_found" };
}

/**
 * Serves your own domain's WKD endpoints (both Advanced and Direct paths + policy)
 * so external senders can auto-discover your public key.
 */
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

  // Policy endpoint: /.well-known/openpgpkey/policy or /.well-known/openpgpkey/<domain>/policy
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

  // Key endpoint: /.well-known/openpgpkey/hu/<hash> or /.well-known/openpgpkey/<domain>/hu/<hash>
  const directMatch = path.match(/^\/\.well-known\/openpgpkey\/hu\/([a-z0-9]{32})$/);
  const advancedMatch = path.match(
    /^\/\.well-known\/openpgpkey\/([^/]+)\/hu\/([a-z0-9]{32})$/,
  );

  const requestedHash = advancedMatch?.[2] ?? directMatch?.[1];
  const requestedDomain = (advancedMatch?.[1] ?? env.RELAY_DOMAIN).toLowerCase();

  if (!requestedHash) {
    return new Response("Not Found", { status: 404, headers: corsHeaders });
  }

  // Optional query parameter ?l=<local-part> lets us check KV route by exact address
  const localParam = url.searchParams.get("l")?.toLowerCase();
  if (localParam && env.PGP_ROUTING_KV) {
    const computed = await computeWkdHash(localParam);
    if (computed === requestedHash) {
      const route = await env.PGP_ROUTING_KV.get<RecipientRouteConfig>(
        `route:${localParam}@${requestedDomain}`,
        "json",
      );
      if (route?.publicKeyArmored) {
        const key = await openpgp.readKey({ armoredKey: route.publicKeyArmored });
        return new Response(key.write(), {
          status: 200,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/octet-stream",
          },
        });
      }
    }
  }

  // Fall back to matching any User ID in env.PGP_PUBLIC_KEY against requestedHash
  if (env.PGP_PUBLIC_KEY) {
    try {
      const key = await openpgp.readKey({ armoredKey: env.PGP_PUBLIC_KEY });
      const userIds = key.getUserIDs();
      for (const uid of userIds) {
        const parsed = parseEmailAddress(uid);
        if (!parsed) continue;
        const hash = await computeWkdHash(parsed.localPart);
        if (hash === requestedHash) {
          return new Response(key.write(), {
            status: 200,
            headers: {
              ...corsHeaders,
              "Content-Type": "application/octet-stream",
            },
          });
        }
      }
    } catch {
      return new Response("Internal Key Error", { status: 500, headers: corsHeaders });
    }
  }

  return new Response("Key Not Found", { status: 404, headers: corsHeaders });
}
