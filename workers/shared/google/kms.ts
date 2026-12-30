import { binaryBytes, isKeyId } from "../v1.ts";
import { resolveGoogleBindings, exchangeMtlsToken, type GoogleEnv } from "./federation.ts";
import { requestGoogleJson, requireGoogle, type JsonObject } from "./transport.ts";

export function signingKeyId(kid: string) {
  requireGoogle(isKeyId(kid));
  return "sign-" + kid.replace(".", "-");
}

/** The full key ID (generation.version) selects a CryptoKey. Only its initial KMS version is used. */
export function keyVersionPath(keyRing: string, kid: string) {
  return `${keyRing}/cryptoKeys/${signingKeyId(kid)}/cryptoKeyVersions/1`;
}

export function requireSoftwareKeyVersion(result: JsonObject, expectedName: string) {
  requireGoogle(result.name === expectedName && result.protectionLevel === "SOFTWARE");
}

/** Pin the key ring, credentials and deadline for all requests in one operation. */
export async function kmsOperation(env: GoogleEnv, deadlineMs: number) {
  const config = resolveGoogleBindings(env);
  const transport = config.profile === "native" ? config.kms
    : await exchangeMtlsToken(config, "cloudkms", deadlineMs);
  return {
    keyRing: config.keyRing,
    request<T>(path: string, parse: (result: JsonObject) => T, body?: JsonObject, method?: "PATCH") {
      return requestGoogleJson("kms", transport, "https://cloudkms.googleapis.com/v1/" + path, deadlineMs, parse, body, method);
    },
  };
}

// Precompute the eight reflected Castagnoli shifts per byte once per isolate.
const crc32cTable = Uint32Array.from({ length: 256 }, (_, crc) => {
  for (let bit = 0; bit < 8; bit++) {
    crc = (crc >>> 1) ^ ((crc & 1) ? 0x82f63b78 : 0);
  }
  return crc;
});

/** Google REST uses a decimal int64 string. Signature verification still checks authenticity. */
export function crc32c(data: Uint8Array): string {
  let crc = -1;
  for (let i = 0; i < data.length; i++) {
    crc = (crc >>> 8) ^ crc32cTable[(crc ^ data[i]!) & 0xff]!;
  }
  return String(~crc >>> 0);
}

/** KMS uses padded base64. Check the raw byte count and CRC before converting to v1 encodings. */
export function decodeKmsBytes(data: unknown, expectedBytes: number, checksum: unknown): Uint8Array {
  requireGoogle(typeof data === "string" && data.length === 4 * Math.ceil(expectedBytes / 3));
  const binary = atob(data);
  requireGoogle(binary.length === expectedBytes && btoa(binary) === data);
  const bytes = binaryBytes(binary);
  requireGoogle(checksum === crc32c(bytes));
  return bytes;
}
