import { base64url, binaryBytes, isCanonicalBase64url, ISSUER_PUBLIC_KEY_BYTES } from "../shared/v1.ts";

export const ISSUER_SIGNATURE_BYTES = 2420;
const encoder = new TextEncoder();
export const utf8 = (text: string) => encoder.encode(text);

/** Marks invalid protocol data so Core can distinguish it from an unavailable dependency. */
export class InvalidWireData extends Error {}

export function assertWire(condition: unknown): asserts condition {
  if (!condition) throw new InvalidWireData();
}

/** Require canonical unpadded base64url. The optional length counts decoded bytes. */
export function decodeBase64url(value: unknown, expectedBytes?: number): Uint8Array {
  assertWire(isCanonicalBase64url(value, expectedBytes));
  return binaryBytes(atob(value.replaceAll("-", "+").replaceAll("_", "/")));
}

export async function hashBase64url(name: "SHA-256" | "SHA-384", bytes: Uint8Array) {
  return base64url(new Uint8Array(await crypto.subtle.digest(name, bytes)));
}

export type ClientAlgorithm = "ES256" | "ML-DSA-65";

export type ClientJwk =
  | { crv: "P-256"; kty: "EC"; x: string; y: string }
  | { alg: "ML-DSA-65"; kty: "AKP"; pub: string };

/** Import a structurally checked public JWK for verification only. */
export async function importClientKey(key: ClientJwk): Promise<CryptoKey> {
  try {
    if (key.kty === "EC") {
      // Uncompressed P-256 point, 0x04 followed by the two 32-byte coordinates.
      const point = new Uint8Array(65);
      point[0] = 4;
      point.set(decodeBase64url(key.x, 32), 1);
      point.set(decodeBase64url(key.y, 32), 33);
      return await crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    }
    assertWire(isCanonicalBase64url(key.pub, 1952));
    return await crypto.subtle.importKey("jwk", key, key.alg, false, ["verify"]);
  } catch (error) {
    // The platform rejects off-curve points at import.
    if (error instanceof DOMException && error.name === "DataError") throw new InvalidWireData();
    throw error;
  }
}

/**
 * Verify the original message bytes with the algorithm bound to the client key.
 * Web Crypto expects raw R || S for ES256. Pure ML-DSA takes the message directly.
 */
export function verifyClientSignature(alg: ClientAlgorithm, key: CryptoKey, message: Uint8Array, signature: Uint8Array) {
  const algorithm = alg === "ES256"
    ? { name: "ECDSA", hash: "SHA-256" }
    : { name: alg, context: new Uint8Array() };
  return crypto.subtle.verify(algorithm, key, signature, message);
}

/**
 * Verify a token or readiness signature. Core supplies the public key from
 * trusted issuer state or, for readiness only, from Rotation's candidate.
 */
export async function verifyIssuerSignature(pub: string, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.byteLength !== ISSUER_SIGNATURE_BYTES) return false;
  assertWire(isCanonicalBase64url(pub, ISSUER_PUBLIC_KEY_BYTES));
  const jwk = { alg: "ML-DSA-44", kty: "AKP", pub };
  const key = await crypto.subtle.importKey("jwk", jwk, jwk.alg, false, ["verify"]);
  return crypto.subtle.verify({ name: jwk.alg, context: new Uint8Array() }, key, signature, message);
}
