import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { test } from "node:test";
import { verifyAdmission } from "../../workers/core/admission.ts";
import { decodeBase64url, verifyIssuerSignature } from "../../workers/core/crypto.ts";
import { assembleToken, tokenSigningInput } from "../../workers/core/token.ts";
import { verifyIssueRequest } from "../../workers/core/wire.ts";
import { isCanonicalBase64url } from "../../workers/shared/v1.ts";
import { createAndroidClient, createClientKey } from "../shared/android-client.mjs";
import { verifyDeviceSample } from "./verify-device.mjs";
import {
  base64url, es256Vector, sha256, iss, mlDsaVector, otherIssuer, mockTrust,
} from "./fixtures.mjs";
import { buildVector } from "./vectors/generate.mjs";

const fromBase64url = text => Buffer.from(text, "base64url");

function admissionRequest({ key, credential, proof }) {
  return { iss, credential, key: Buffer.from(key), proof };
}

for (const sample of [es256Vector, mlDsaVector]) {
  const { alg, jkt, playToken, requestHash, kid, claims, tokenInput, tokenSignature, credential, pub } = sample;
  test(alg + " replays public OpenSSL vectors, from exact POST to verified facts", async () => {
    assert.deepEqual(buildVector(alg, sample), sample);
    assert.deepEqual(await verifyIssueRequest(Buffer.from(sample.post), iss),
      { code: "ok", jkt, playToken, requestHash });
    const input = tokenSigningInput(kid, claims);
    assert.equal(Buffer.from(input).toString(), tokenInput);
    assert.equal(assembleToken(input, fromBase64url(tokenSignature)), credential);
    assert.equal(await verifyIssuerSignature(pub, input, fromBase64url(tokenSignature)), true);
    const { exp, playIntegrity } = claims;
    assert.deepEqual(await verifyAdmission(admissionRequest(sample), mockTrust(sample)),
      { code: "ok", jkt, kid, exp, playIntegrity });
  });

  test(alg + " simulated Android exchange binds both signatures to one key and the exact nested request", async () => {
    const device = () => createAndroidClient(alg, { issuer: iss, playToken: "synthetic" });
    const android = device();
    const nested = android.present(credential, sample.nestedFields);
    assert.equal(nested.proof.slice(0, nested.proof.lastIndexOf(".")), sample.nestedProofInput);

    const post = base64url(android.body) + ".";
    const { proof } = android.present("YQ.Yg.Yw", sample.nestedFields);
    assert.deepEqual(await verifyDeviceSample(post + proof), { alg, requestId: JSON.parse(android.body).requestId });
    await assert.rejects(verifyDeviceSample(base64url(device().body) + "." + proof), /signature/);
    await assert.rejects(verifyDeviceSample(post + nested.proof), /proof input/);
  });

  test(alg + " rejects a second client signing the first client's exact inputs", async () => {
    const second = createClientKey(alg);
    assert.notEqual(second.jkt, jkt);

    // Core must derive B's thumbprint even though B signed A's input.
    const post = { ...JSON.parse(sample.post), key: second.key, sig: second.signMessage(sample.P) };
    assert.deepEqual(await verifyIssueRequest(Buffer.from(JSON.stringify(post)), iss), { code: "denied" });

    // B signs the same challenge, context and hash of A's credential.
    const original = admissionRequest(sample);
    const proof = sample.proofInput + "." + second.signMessage(sample.proofInput);
    const substituted = { ...original, key: second.keyBytes, proof };
    assert.deepEqual(await verifyAdmission(substituted, mockTrust(sample)), { code: "denied" });
  });

  test(alg + " rejects malformed and misbound issue requests", async () => {
    const { post } = sample;
    const body = JSON.parse(post);
    const encode = change => JSON.stringify({ ...body, ...change });
    for (const text of [
      encode({ alg }), encode({ jkt }),
      encode({ key: { ...body.key, priv: "" } }), encode({ key: Object.fromEntries(Object.entries(body.key).reverse()) }),
      encode({ sig: body.sig + "=" }), encode({ sig: body.sig.slice(1) }),
    ]) {
      assert.deepEqual(await verifyIssueRequest(Buffer.from(text), iss), { code: "bad_request" });
    }
    for (const text of [
      encode({ playToken: playToken + "!" }),
      encode({ requestId: base64url(Buffer.alloc(16)) }),
      encode({ sig: base64url(Buffer.alloc(fromBase64url(body.sig).length)) }),
    ]) {
      assert.deepEqual(await verifyIssueRequest(Buffer.from(text), iss), { code: "denied" });
    }
    assert.deepEqual(await verifyIssueRequest(Buffer.from(post), otherIssuer), { code: "denied" });
  });

  test(alg + " authenticates the original key and all signed service fields", async () => {
    const payload = admissionRequest(sample);
    const { key, proof } = payload;
    const [header, body, signature] = proof.split(".");
    const fields = JSON.parse(fromBase64url(body));
    assert.deepEqual(fields, { v: 1, aud: iss, ...sample.expected, ath: sha256(credential) });
    for (const field of Object.keys(sample.expected)) {
      const changed = base64url(JSON.stringify({ ...fields, [field]: "other" }));
      const request = { ...payload, proof: [header, changed, signature].join(".") };
      assert.deepEqual(await verifyAdmission(request, mockTrust(sample)), { code: "denied" });
    }
    assert.deepEqual(await verifyAdmission({ ...payload, key: JSON.parse(sample.key) }, mockTrust(sample)),
      { code: "unavailable" });
    for (const change of [
      { key: Buffer.from(" " + sample.key) },
      { key: Buffer.from(sample.key.replace('"kty":', '"kty":null,"kty":')) },
      { key: Buffer.from(key).reverse() }, { proof: proof + "=" }, { proof: credential },
      { proof: proof + "." }, { proof: proof + ".extra" }, { credential: credential + "." },
      { proof: proof.slice(0, -8) + "AAAAAAAA" },
    ]) {
      assert.deepEqual(await verifyAdmission({ ...payload, ...change }, mockTrust(sample)), { code: "denied" });
    }
  });
}

test("device CLI requires five distinct request IDs and both test and runner success", () => {
  const samples = Array.from({ length: 5 }, () => {
    const android = createAndroidClient("ES256", { issuer: iss, playToken: "synthetic" });
    const { proof } = android.present("YQ.Yg.Yw", es256Vector.nestedFields);
    return "INSTRUMENTATION_STATUS: verifierSample=" + base64url(android.body) + "." + proof +
      "\r\nINSTRUMENTATION_STATUS_CODE: 2";
  });
  for (const [exchanges, status, result, success] of [
    [samples, 0, -1, true], [samples.slice(0, 1), 0, -1, false], [Array(5).fill(samples[0]), 0, -1, false],
    [samples, -2, -1, false], [samples, 0, 0, false], [samples, 0, null, false],
  ]) {
    const lines = ["INSTRUMENTATION_STATUS_CODE: 1", ...exchanges, "INSTRUMENTATION_STATUS_CODE: " + status];
    if (result !== null) lines.push("INSTRUMENTATION_CODE: " + result);
    const run = spawnSync(process.execPath, ["verify-device.mjs"], { cwd: import.meta.dirname, input: lines.join("\r\n") });
    assert.ifError(run.error);
    assert.equal(run.status, success ? 0 : 1);
  }
});

test("POSTs require canonical JSON, a 16-byte request ID and an opaque ASCII Play token", async () => {
  const { post } = es256Vector;
  const body = JSON.parse(post);
  const encode = change => JSON.stringify({ ...body, ...change });
  for (const text of [
    "null", "[]", "{}", "\ufeff" + post, post + "\n", post.replace('"v":1', '"v":1.0'),
    post.replace('"v":1', '"v":1,"v":1'), post.replace('"v":1', '"v":1,"extra":true'),
    JSON.stringify(Object.fromEntries(Object.entries(body).reverse())),
    post.replace("example", "\\u0065xample"), post.replace('"kty":', '"kty":null,"kty":'),
    encode({ v: "1" }), encode({ key: es256Vector.key }),
    encode({ requestId: base64url(Buffer.alloc(17)) }),
    encode({ requestId: "A".repeat(21) + "B" }),
    ...["", " ", "x\t", "é", '"', "\\", "\x7f", 123].map(playToken => encode({ playToken })),
  ]) {
    assert.deepEqual(await verifyIssueRequest(Buffer.from(text), iss), { code: "bad_request" });
  }
});

test("base64url requires canonical final symbols and preserves all bytes at protocol lengths", () => {
  for (const prefix of ["", "A", "AA", "AAA"]) {
    for (const last of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
      const text = prefix + last;
      const bytes = fromBase64url(text);
      assert.equal(isCanonicalBase64url(text), base64url(bytes) === text, text);
    }
  }
  for (const bad of ["", "AA=", "AA\n", "A+", "A/", "ÅA", null, 42, ["AA"]]) {
    assert.equal(isCanonicalBase64url(bad), false);
  }

  for (const size of [16, 32, 48, 64, 1312, 1952, 2420, 3309]) {
    const bytes = Uint8Array.from({ length: size }, (_, index) => 255 - index);
    const encoded = base64url(bytes);
    assert.deepEqual(decodeBase64url(encoded, size), bytes);
    assert.throws(() => decodeBase64url(encoded, size + 1));
    for (const bad of [encoded + "=", encoded + "\n", "+" + encoded.slice(1), "/" + encoded.slice(1)]) {
      assert.throws(() => decodeBase64url(bad, size));
    }
    if (size % 3) {
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      const noncanonical = encoded.slice(0, -1) + alphabet[alphabet.indexOf(encoded.at(-1)) + 1];
      assert.deepEqual(fromBase64url(noncanonical), Buffer.from(bytes));
      assert.throws(() => decodeBase64url(noncanonical, size));
    }
  }
});

test("invalid P-256 point, DER on wire and malformed UTF-8 fail as malformed input", async () => {
  const body = JSON.parse(es256Vector.post);
  const field = base64url(Buffer.alloc(32));
  const key = { ...body.key, x: field, y: field };
  for (const value of [
    Buffer.from(JSON.stringify({ ...body, key })),
    Buffer.from(JSON.stringify({ ...body, sig: es256Vector.der.issue })),
    Buffer.concat([Buffer.of(0xff), Buffer.from(es256Vector.post)]),
  ]) {
    assert.deepEqual(await verifyIssueRequest(value, iss), { code: "bad_request" });
  }
});

test("POST, Play and key limits are independent, including the last allowed byte", async () => {
  const body = JSON.parse(mlDsaVector.post);
  const send = changes => verifyIssueRequest(Buffer.from(JSON.stringify({ ...body, ...changes })), iss);
  assert.deepEqual(await send({ playToken: "~".repeat(24576) }), { code: "denied" });
  assert.deepEqual(await send({ playToken: "~".repeat(24577) }), { code: "too_large" });
  assert.deepEqual(await send({ playToken: "é".repeat(12288) }), { code: "bad_request" });
  assert.deepEqual(await send({ playToken: "é".repeat(12288) + "!" }), { code: "too_large" });
  assert.deepEqual(await send({ key: "a".repeat(4094) }), { code: "bad_request" });
  assert.deepEqual(await send({ key: "a".repeat(4095) }), { code: "too_large" });
  assert.deepEqual(await verifyIssueRequest(Buffer.alloc(32768), iss), { code: "bad_request" });
  assert.deepEqual(await verifyIssueRequest(Buffer.alloc(32769), iss), { code: "too_large" });
});

test("ML-DSA issuance binds the RFC 9964 thumbprint to the full 24 KiB Play token", async () => {
  // Appendix A.1 publishes this example seed and thumbprint independently of Core.
  const privateKey = createPrivateKey({ key: Buffer.alloc(32), format: "raw-seed", asymmetricKeyType: "ml-dsa-65" });
  const { alg, kty, pub } = createPublicKey(privateKey).export({ format: "jwk" });
  const jkt = "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM";
  const body = { ...JSON.parse(mlDsaVector.post), key: { alg, kty, pub }, playToken: "~".repeat(24576) };
  const sha384 = value => createHash("sha384").update(value).digest("base64url");
  const requestHash = sha384(["ssv1.issue", iss, body.requestId, alg, jkt].join("\n"));
  const message = Buffer.from(["ssv1.issue-proof", requestHash, sha384(body.playToken)].join("\n"));
  for (const [input, context, code] of [
    [message, "", "ok"], [message, "other", "denied"],
    [createHash("sha256").update(message).digest(), "", "denied"],
  ]) {
    const sig = base64url(sign(null, input, { key: privateKey, context: Buffer.from(context) }));
    const result = await verifyIssueRequest(Buffer.from(JSON.stringify({ ...body, sig })), iss);
    assert.deepEqual(result, code === "ok" ? { code, requestHash, jkt, playToken: body.playToken } : { code });
  }
});
