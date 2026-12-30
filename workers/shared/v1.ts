// Keep this module import-free. The standalone deploy check also validates issuer origins.
export const MAX_BODY_BYTES = 32 * 1024;
export const MAX_COMPACT_JWS_BYTES = 8192;
export const MAX_TOKEN_TTL_SECONDS = 3600;
export const ISSUER_PUBLIC_KEY_BYTES = 1312;
export const MAX_SNAPSHOT_KEYS = 3;
export const SIGNING_WINDOW_SECONDS = 90 * 86_400;

export function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Check unpadded base64url without decoding. The optional length counts decoded bytes. */
export function isCanonicalBase64url(value: unknown, expectedBytes?: number): value is string {
  if (typeof value !== "string") return false;
  if (expectedBytes !== undefined && value.length !== Math.ceil(expectedBytes * 4 / 3)) return false;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return false;
  // RFC 4648 §3.5 requires zero unused bits in the final symbol of a partial quartet.
  switch (value.length % 4) {
    case 0: return true;
    case 2: return /[AQgw]$/.test(value);
    case 3: return /[AEIMQUYcgkosw048]$/.test(value);
    default: return false;
  }
}

/** Copy the binary string returned by atob without UTF-8 conversion. */
export function binaryBytes(binary: string): Uint8Array {
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Check the compact envelope. Core separately checks each segment's canonical encoding. */
export function isCompactJwsText(value: unknown): value is string {
  return typeof value === "string" && value.length <= MAX_COMPACT_JWS_BYTES &&
    /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
}

/**
 * A ready issuer key signs during `[start, end)` in Unix seconds. After a routine
 * handover, rotation retains the public key until `end + 3660`, by which time
 * every token signed during that window has expired.
 */
export type IssuerKey = { version: number; pub: string; start: number; end: number };
export type IssuerSnapshot = {
  v: 1;
  iss: string;
  seq: number;
  stop: boolean;
  generation: string;
  keys: IssuerKey[];
};

export type ReadinessCandidate = { iss: string; kid: string; pub: string };

/** Validate the origin's spelling. Callers must still match the configured issuer exactly. */
export function isIssuerOrigin(value: unknown): value is string {
  if (typeof value !== "string" || !value.startsWith("https://")) return false;
  const host = value.slice("https://".length);
  if (host.length > 253) return false;
  const labels = host.split(".");
  if (labels.length < 2 || !labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return false;
  // URL parsers treat a numeric final label, including bare 0x, as an IPv4 candidate.
  if (/^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1)!)) return false;
  try {
    return new URL(value).origin === value;
  } catch {
    return false;
  }
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

/** Check an unordered RPC or configuration record. Signed JSON also requires canonical byte checks. */
export function hasExactFields(value: unknown, fields: string[]): value is Record<string, unknown> {
  return isPlainObject(value) && Object.keys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field));
}

export function isPositiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

export function isUuidV4(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
}

export const isGeneration = isUuidV4;

export function keyId(generation: string, version: number): string {
  if (!isGeneration(generation) || !isPositiveInteger(version)) throw new Error("Invalid signing key");
  return generation + "." + version;
}

export function isKeyId(value: unknown): value is string {
  // 36 UUID characters, a dot, and at most 16 safe-integer digits.
  if (typeof value !== "string" || value.length > 53 || value[36] !== "." || !isGeneration(value.slice(0, 36))) {
    return false;
  }
  const version = value.slice(37);
  return /^[1-9][0-9]*$/.test(version) && isPositiveInteger(Number(version));
}

function isIssuerPublicKey(value: unknown): value is string {
  return isCanonicalBase64url(value, ISSUER_PUBLIC_KEY_BYTES);
}

export function isReadinessCandidate(value: unknown, iss: string): value is ReadinessCandidate {
  return hasExactFields(value, ["iss", "kid", "pub"]) && isIssuerOrigin(iss) && value.iss === iss &&
    isKeyId(value.kid) && isIssuerPublicKey(value.pub);
}

/**
 * Validate a complete publication against the expected issuer. Reject the whole
 * snapshot if any key is invalid or signing windows overlap. Rotation owns
 * readiness checks and publication order. Core checks freshness and rollback on read.
 */
export function parseSnapshot(input: unknown, iss: string): IssuerSnapshot {
  if (!hasExactFields(input, ["v", "iss", "seq", "stop", "generation", "keys"]) ||
      input.v !== 1 || !isIssuerOrigin(iss) || input.iss !== iss ||
      !Number.isSafeInteger(input.seq) || typeof input.seq !== "number" || input.seq < 0 ||
      typeof input.stop !== "boolean" || !isGeneration(input.generation) ||
      !Array.isArray(input.keys) || input.keys.length > MAX_SNAPSHOT_KEYS || (!input.stop && !input.keys.length)) {
    throw new Error("Invalid issuer snapshot");
  }

  const keys: IssuerKey[] = [];
  for (const key of input.keys) {
    if (!hasExactFields(key, ["version", "pub", "start", "end"]) ||
        !isPositiveInteger(key.version) || key.version <= (keys.at(-1)?.version ?? 0) || !isIssuerPublicKey(key.pub) ||
        typeof key.start !== "number" || !Number.isSafeInteger(key.start) ||
        typeof key.end !== "number" || !Number.isSafeInteger(key.end) ||
        key.end <= key.start || key.end - key.start > SIGNING_WINDOW_SECONDS) {
      throw new Error("Invalid issuer key");
    }
    const { version, pub, start, end } = key;
    if (keys.some(other => start < other.end && other.start < end)) {
      throw new Error("Overlapping signing windows");
    }
    keys.push({ version, pub, start, end });
  }
  return { v: 1, iss, seq: input.seq, stop: input.stop, generation: input.generation, keys };
}
