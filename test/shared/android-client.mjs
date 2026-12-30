import { createHash, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";

export const iss = "https://auth.example.test";

const hash = (bits, data) => createHash("sha" + bits).update(data).digest("base64url");
const encodeSegment = data => Buffer.from(JSON.stringify(data)).toString("base64url");

// Both the simulated app and cross-client tests need real, independently signed messages.
export function createClientKey(alg) {
  const isEs256 = alg === "ES256";
  if (!isEs256 && alg !== "ML-DSA-65") throw new Error("Unsupported test client algorithm");
  const clientPair = isEs256 ? generateKeyPairSync("ec", { namedCurve: "prime256v1" }) : generateKeyPairSync("ml-dsa-65");
  const { crv, x, y, kty, pub } = clientPair.publicKey.export({ format: "jwk" });
  const key = isEs256 ? { crv, kty, x, y } : { alg, kty, pub };
  const keyBytes = Buffer.from(JSON.stringify(key));
  const jkt = hash(256, keyBytes);
  const algorithm = isEs256 ? "sha256" : null;
  const options = isEs256 ? { dsaEncoding: "ieee-p1363" } : {};
  function signMessage(input) {
    const bytes = Buffer.from(input);
    const signature = sign(algorithm, bytes, { key: clientPair.privateKey, ...options });
    if (!verify(algorithm, bytes, { key: clientPair.publicKey, ...options }, signature)) {
      throw new Error("Invalid test client signature");
    }
    return signature.toString("base64url");
  }
  return { key, keyBytes, jkt, signMessage };
}

// Build signed bytes independently so Worker encoding changes cannot alter the test client too.
export function createAndroidClient(alg, { issuer = iss, playToken = randomBytes(64).toString("base64url") } = {}) {
  const { key, keyBytes, jkt, signMessage } = createClientKey(alg);
  const requestId = randomBytes(16).toString("base64url");
  const requestHash = hash(384, ["ssv1.issue", issuer, requestId, alg, jkt].join("\n"));
  const sig = signMessage(["ssv1.issue-proof", requestHash, hash(384, playToken)].join("\n"));
  const body = Buffer.from(JSON.stringify({ v: 1, requestId, key, playToken, sig }));
  return {
    requestHash, body, playToken, jkt,
    present(credential, fields = { chal: randomBytes(32).toString("base64url") }) {
      const header = encodeSegment({ alg, typ: "ssv-proof+jws" });
      const data = encodeSegment({ v: 1, aud: issuer, ...fields, ath: hash(256, credential) });
      const input = header + "." + data;
      // This fixture also supplies the service side of the RPC. Android sends only credential, key and proof.
      return { iss: issuer, credential, key: Buffer.from(keyBytes), proof: input + "." + signMessage(input) };
    },
  };
}
