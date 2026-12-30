import { createHash, generateKeyPairSync } from "node:crypto";
import es256Vector from "./vectors/ES256.json" with { type: "json" };
import mlDsaVector from "./vectors/ML-DSA-65.json" with { type: "json" };

export { es256Vector, mlDsaVector };
export const base64url = value => Buffer.from(value).toString("base64url");
export const sha256 = text => createHash("sha256").update(text).digest("base64url");
export const { iat, iss } = es256Vector;
export const otherIssuer = "https://verifier.example.net";

export function snapshotFor({ pub, kid }) {
  const [generation, version] = kid.split(".");
  const issuerKey = { version: Number(version), pub, start: iat, end: iat + 1 };
  return { v: 1, iss, seq: 1, stop: false, generation, keys: [issuerKey] };
}

export function mockTrust(key, options = {}) {
  return { iss, now: () => iat * 1000, read: async () => snapshotFor(key), ...options };
}

export const clientPair = generateKeyPairSync("ml-dsa-65");
export const clientJwk = { alg: "ML-DSA-65", kty: "AKP", pub: clientPair.publicKey.export({ format: "jwk" }).pub };
export const clientKeyJson = JSON.stringify(clientJwk);
export const claims = { ...es256Vector.claims, cnf: { jkt: sha256(clientKeyJson) }, exp: iat + 3600 };
