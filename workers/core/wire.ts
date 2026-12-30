import { isCanonicalBase64url, isJsonObject, MAX_BODY_BYTES } from "../shared/v1.ts";
import {
  assertWire, decodeBase64url, hashBase64url, importClientKey, InvalidWireData, utf8, verifyClientSignature,
  type ClientAlgorithm, type ClientJwk,
} from "./crypto.ts";

export const MAX_CLIENT_KEY_BYTES = 4096;
const MAX_PLAY_TOKEN_BYTES = 24 * 1024;

// Decode each complete message independently. Preserve any BOM so JSON.parse rejects it.
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function assertOrderedFields(value: unknown, ...names: string[]): asserts value is Record<string, unknown> {
  assertWire(isJsonObject(value));
  const keys = Object.keys(value);
  assertWire(keys.length === names.length && keys.every((key, i) => key === names[i]));
}

/** Keep the original text for the caller's canonical comparison. */
export function decodeJson(bytes: Uint8Array) {
  try {
    const text = decoder.decode(bytes);
    const value: unknown = JSON.parse(text);
    return { text, value };
  } catch {
    throw new InvalidWireData();
  }
}

/** Reject alternate spellings and duplicates. Callers check required fields separately. */
export function parseCanonicalJson(bytes: Uint8Array): unknown {
  const { text, value } = decodeJson(bytes);
  try {
    if (JSON.stringify(value) === text) return value;
  } catch {
    // An excessively nested request can also exceed the serializer's stack.
  }
  throw new InvalidWireData();
}

/** Check the public JWK shape. `importClientKey` validates the encoded key material. */
function parseClientJwk(value: unknown): ClientJwk {
  assertWire(isJsonObject(value));
  if (value.kty === "EC") {
    assertOrderedFields(value, "crv", "kty", "x", "y");
    assertWire(value.crv === "P-256" && typeof value.x === "string" && typeof value.y === "string");
    return { crv: value.crv, kty: value.kty, x: value.x, y: value.y };
  }
  assertOrderedFields(value, "alg", "kty", "pub");
  assertWire(value.alg === "ML-DSA-65" && value.kty === "AKP" && typeof value.pub === "string");
  return { alg: value.alg, kty: value.kty, pub: value.pub };
}

/** Only a proof carries an algorithm in its header. The public key determines it for both messages. */
export async function parseClientSignatureAndImportKey(key: unknown, algorithm: unknown, signature: unknown) {
  const jwk = parseClientJwk(key);
  const alg: ClientAlgorithm = jwk.kty === "EC" ? "ES256" : jwk.alg;
  assertWire(algorithm === undefined || algorithm === alg);
  const signatureBytes = decodeBase64url(signature, alg === "ES256" ? 64 : 3309);
  return { alg, publicKey: await importClientKey(jwk), signatureBytes };
}

type RequestVerificationResult =
  | { code: "ok"; jkt: string; requestHash: string; playToken: string }
  | { code: "bad_request" | "denied" | "too_large" };

/**
 * Verify the original POST bytes against the configured issuer before calling Play.
 * Core matches the decoded Play evidence to the returned request hash.
 * Unexpected crypto failures propagate.
 */
export async function verifyIssueRequest(body: Uint8Array, iss: string): Promise<RequestVerificationResult> {
  try {
    assertWire(body instanceof Uint8Array);
    if (body.byteLength > MAX_BODY_BYTES) return { code: "too_large" };
    const data = parseCanonicalJson(body);
    assertOrderedFields(data, "v", "requestId", "key", "playToken", "sig");
    const { v, requestId, key, playToken, sig } = data;
    assertWire(typeof playToken === "string");
    // Avoid copying oversized tokens. Non-ASCII input still needs the UTF-8 byte check.
    if (playToken.length > MAX_PLAY_TOKEN_BYTES) return { code: "too_large" };
    const keyBytes = utf8(JSON.stringify(key));
    if (keyBytes.length > MAX_CLIENT_KEY_BYTES) return { code: "too_large" };
    const playTokenBytes = utf8(playToken);
    if (playTokenBytes.length > MAX_PLAY_TOKEN_BYTES) return { code: "too_large" };
    assertWire(v === 1 && isCanonicalBase64url(requestId, 16));
    assertWire(/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(playToken));
    const { alg, publicKey, signatureBytes } = await parseClientSignatureAndImportKey(key, undefined, sig);
    const jkt = await hashBase64url("SHA-256", keyBytes);
    const requestHash = await hashBase64url("SHA-384", utf8(["ssv1.issue", iss, requestId, alg, jkt].join("\n")));
    const playTokenHash = await hashBase64url("SHA-384", playTokenBytes);
    const message = utf8(["ssv1.issue-proof", requestHash, playTokenHash].join("\n"));
    if (!await verifyClientSignature(alg, publicKey, message, signatureBytes)) return { code: "denied" };
    return { code: "ok", jkt, requestHash, playToken };
  } catch (error) {
    if (error instanceof InvalidWireData) return { code: "bad_request" };
    throw error;
  }
}
