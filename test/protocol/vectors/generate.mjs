// node test/protocol/vectors/generate.mjs replaces both examples with fresh signatures.
// Calling buildVector(alg, saved) reproduces every byte from public data only.
import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { writeFileSync } from "node:fs";

const base64url = bytes => Buffer.from(bytes).toString("base64url");
const fromBase64url = text => Buffer.from(text, "base64url");
const hash = (bits, text) => createHash("sha" + bits).update(text).digest("base64url");
const encodeSegment = value => base64url(JSON.stringify(value));
const exportSpki = key => base64url(key.export({ format: "der", type: "spki" }));
const importSpki = encoded => createPublicKey({ key: fromBase64url(encoded), type: "spki", format: "der" });

// Only handle the short-form DER produced here by OpenSSL for P-256.
function derToRawP256(der) {
  assert.equal(der[0], 0x30);
  assert.equal(der[1], der.length - 2);
  let offset = 2;
  const raw = Buffer.alloc(64);
  for (const end of [32, 64]) {
    assert.equal(der[offset++], 2);
    const length = der[offset++];
    let part = der.subarray(offset, offset += length);
    if (part[0] === 0) part = part.subarray(1);
    assert.ok(part.length <= 32);
    part.copy(raw, end - part.length);
  }
  assert.equal(offset, der.length);
  return raw;
}

export function buildVector(alg, saved) {
  const isEs256 = alg === "ES256";
  const issuer = saved ? { publicKey: importSpki(saved.issuerSpki) } : generateKeyPairSync("ml-dsa-44");
  const client = saved ? { publicKey: importSpki(saved.clientSpki) } : isEs256
    ? generateKeyPairSync("ec", { namedCurve: "prime256v1" }) : generateKeyPairSync("ml-dsa-65");
  const issuerSpki = exportSpki(issuer.publicKey);
  const clientSpki = exportSpki(client.publicKey);
  const pub = issuer.publicKey.export({ format: "jwk" }).pub;
  const { crv, kty, x, y, pub: raw } = client.publicKey.export({ format: "jwk" });
  const key = JSON.stringify(isEs256 ? { crv, kty, x, y } : { alg, kty, pub: raw });
  const jkt = hash(256, key);
  const iss = "https://verifier.example.org";
  const kid = "11111111-1111-4111-8111-111111111111.7";
  const iat = 1800000000;
  const requestId = base64url(Buffer.from("0123456789abcdef"));
  const C = ["ssv1.issue", iss, requestId, alg, jkt].join("\n");
  const requestHash = hash(384, C);
  const playToken = "example.opaque-play-token_+/=";
  const P = ["ssv1.issue-proof", requestHash, hash(384, playToken)].join("\n");

  const der = {};
  function signClientMessage(message, field) {
    const data = Buffer.from(message);
    let sig;
    if (isEs256) {
      let encoded;
      if (saved) encoded = fromBase64url(saved.der[field]);
      else {
        // Force short R and sign-padded S for an Android conversion example.
        do {
          encoded = sign("sha256", data, client.privateKey);
        } while (field === "issue" && (encoded[3] !== 31 || encoded[36] !== 33));
      }
      der[field] = base64url(encoded);
      sig = derToRawP256(encoded);
      assert.ok(verify("sha256", data, { key: client.publicKey, dsaEncoding: "ieee-p1363" }, sig));
    } else {
      sig = saved ? fromBase64url(saved[field + "Signature"]) : sign(null, data, client.privateKey);
      assert.ok(verify(null, data, client.publicKey, sig));
    }
    return base64url(sig);
  }

  const issueSignature = signClientMessage(P, "issue");
  const post = JSON.stringify({ v: 1, requestId, key: JSON.parse(key), playToken, sig: issueSignature });
  const claims = {
    iss, aud: iss, iat, exp: iat + 3590, cnf: { jkt },
    playIntegrity: {
      appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED" },
      accountDetails: { appLicensingVerdict: "UNLICENSED" },
      deviceIntegrity: isEs256 ? {} : { deviceRecognitionVerdict: [] },
    },
  };
  const tokenInput = encodeSegment({ alg: "ML-DSA-44", kid, typ: "ssv-access+jwt" }) + "." + encodeSegment(claims);
  const tokenSignature = saved ? saved.tokenSignature : base64url(sign(null, Buffer.from(tokenInput), issuer.privateKey));
  assert.ok(verify(null, Buffer.from(tokenInput), issuer.publicKey, fromBase64url(tokenSignature)));
  const credential = tokenInput + "." + tokenSignature;
  const context = "example context";
  const expected = { chal: base64url(Buffer.alloc(32, 171)), svc: "service", op: "example", ctx: hash(384, context) };
  const ath = hash(256, credential);
  const inputFor = fields => encodeSegment({ alg, typ: "ssv-proof+jws" }) + "." +
    encodeSegment({ v: 1, aud: iss, ...fields, ath });
  const proofInput = inputFor(expected);
  const proofSignature = signClientMessage(proofInput, "proof");
  const proof = proofInput + "." + proofSignature;
  // A second encoding example does not require the saved client's private key.
  const nestedFields = {
    chal: expected.chal, svc: "service", op: "example",
    resource: { id: "9007199254740993", path: "a/b", tags: ['雪"', null, "\b\f\u0001\u2028", -9007199254740991, true] },
  };
  return {
    alg, iss, kid, iat, issuerSpki, pub, clientSpki, key, jkt, requestId, C, requestHash, playToken, P,
    issueSignature, post, claims, tokenInput, tokenSignature, credential, context, expected, ath, proofInput,
    proofSignature, proof, ...(isEs256 ? { der } : {}), nestedFields, nestedProofInput: inputFor(nestedFields),
  };
}

if (import.meta.main) {
  for (const alg of ["ES256", "ML-DSA-65"]) {
    writeFileSync(new URL(alg + ".json", import.meta.url), JSON.stringify(buildVector(alg), null, 2) + "\n");
  }
}
