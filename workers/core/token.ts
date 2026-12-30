import {
  base64url, isCanonicalBase64url, isCompactJwsText, isJsonObject, isKeyId,
  MAX_COMPACT_JWS_BYTES, MAX_TOKEN_TTL_SECONDS,
} from "../shared/v1.ts";
import { assertWire, decodeBase64url, ISSUER_SIGNATURE_BYTES, utf8 } from "./crypto.ts";
import { readPlayClaims, type PlayIntegrityClaims } from "./play.ts";
import { decodeJson, parseCanonicalJson, assertOrderedFields } from "./wire.ts";

const decoder = new TextDecoder();

// Reserve the second dot and the unpadded base64url signature before signing.
export const MAX_SIGNING_INPUT_BYTES = MAX_COMPACT_JWS_BYTES - 1 - Math.ceil(ISSUER_SIGNATURE_BYTES * 4 / 3);

/** Verification Token payload. Both timestamps use whole Unix seconds. */
export interface TokenClaims {
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  cnf: { jkt: string };
  playIntegrity: PlayIntegrityClaims;
}

/** Reject ambiguous spellings and numeric rounding before looking up a snapshot key. */
export function parseKeyId(kid: unknown) {
  assertWire(isKeyId(kid));
  const [generation, version] = kid.split(".");
  return { kid, generation: generation!, version: Number(version) };
}

/** Reserve the entire signature before dispatching to KMS. */
export function tokenSigningInput(kid: string, claims: TokenClaims): Uint8Array {
  assertWire(isKeyId(kid));
  const header = utf8(JSON.stringify({ alg: "ML-DSA-44", kid, typ: "ssv-access+jwt" }));
  const payloadText = JSON.stringify(claims);
  // String length is a lower bound on UTF-8 size. Avoid allocating large rejected Play payloads.
  assertWire(payloadText.length <= MAX_SIGNING_INPUT_BYTES);
  const payload = utf8(payloadText);
  assertWire(payload.length <= MAX_SIGNING_INPUT_BYTES);
  const input = utf8(base64url(header) + "." + base64url(payload));
  assertWire(input.length <= MAX_SIGNING_INPUT_BYTES);
  return input;
}

/** Assemble the token after Core has locally verified the signature over this exact input. */
export function assembleToken(input: Uint8Array, signature: Uint8Array): string {
  assertWire(input.length <= MAX_SIGNING_INPUT_BYTES && signature.length === ISSUER_SIGNATURE_BYTES);
  return decoder.decode(input) + "." + base64url(signature);
}

/**
 * Split the compact JWS and parse only its untrusted header. Keep the encoded
 * payload and signature for the caller, and the exact signing input for verification.
 */
export function splitJws(value: unknown) {
  assertWire(isCompactJwsText(value));
  const input = value.slice(0, value.lastIndexOf("."));
  const headerSegment = input.slice(0, input.indexOf("."));
  const payloadSegment = input.slice(headerSegment.length + 1);
  const signatureSegment = value.slice(input.length + 1);
  return { header: parseCanonicalJson(decodeBase64url(headerSegment)), payloadSegment, signatureSegment, input };
}

export function readTokenKey(header: unknown) {
  assertOrderedFields(header, "alg", "kid", "typ");
  assertWire(header.alg === "ML-DSA-44" && header.typ === "ssv-access+jwt");
  return parseKeyId(header.kid);
}

/**
 * Check a signed payload against the v1 schema, configured issuer and lifetime limit.
 * Admission separately checks the signing window, current time and key binding.
 * It does not reapply current issuance policy to older tokens.
 */
export function parseTokenClaims(payload: Uint8Array, iss: string): TokenClaims {
  const { text, value: data } = decodeJson(payload);
  assertWire(isJsonObject(data));
  const { aud, iat, exp, cnf } = data;
  assertWire(data.iss === iss && aud === iss);
  assertWire(typeof iat === "number" && Number.isSafeInteger(iat));
  assertWire(typeof exp === "number" && Number.isSafeInteger(exp) && iat < exp && exp - iat <= MAX_TOKEN_TTL_SECONDS);
  assertWire(isJsonObject(cnf) && isCanonicalBase64url(cnf.jkt, 32));
  const playIntegrity = readPlayClaims(data.playIntegrity);
  assertWire(playIntegrity);
  const claims = { iss, aud, iat, exp, cnf: { jkt: cnf.jkt }, playIntegrity };
  // Rebuilding rejects duplicates, alternate spellings and unexpected or reordered fixed fields.
  assertWire(JSON.stringify(claims) === text);
  return claims;
}
