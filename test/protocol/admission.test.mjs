import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { checkGrantStatus, verifyAdmission } from "../../workers/core/admission.ts";
import {
  base64url, claims, clientPair, sha256, iat, iss, clientJwk, clientKeyJson, mlDsaVector, otherIssuer,
  mockTrust, snapshotFor,
} from "./fixtures.mjs";

// Independent signer for negative cases. Every altered token gets a new
// signature AND a fresh, correctly bound proof unless explicitly overridden.
const issuerPair = generateKeyPairSync("ml-dsa-44");
const pub = issuerPair.publicKey.export({ format: "jwk" }).pub;
const generation = "11111111-1111-4111-8111-111111111111";
const otherGeneration = "22222222-2222-4222-8222-222222222222";
const tokenHeader = { alg: "ML-DSA-44", kid: generation + ".17", typ: "ssv-access+jwt" };
const proofHeader = { alg: clientJwk.alg, typ: "ssv-proof+jws" };
const issuerKey = { kid: tokenHeader.kid, pub };
const json = value => typeof value === "string" ? value : JSON.stringify(value);

function signJws(header, payload, pair, mode) {
  const input = base64url(json(header)) + "." + base64url(json(payload));
  const message = mode === "prehash" ? createHash("sha256").update(input).digest() : Buffer.from(input);
  const context = Buffer.from(mode === "context" ? "other" : "");
  const signature = sign(null, message, { key: pair.privateKey, context });
  if (mode === "corrupt") signature[0] ^= 1;
  return input + "." + base64url(signature);
}

function presentation(options = {}) {
  const credential = signJws(options.header ?? tokenHeader, options.body ?? claims, issuerPair, options.issuerMode);
  const payload = { v: 1, aud: iss, ath: sha256(credential), ...options.proofFields };
  const proof = signJws(options.proofHeader ?? proofHeader, options.edit?.(JSON.stringify(payload)) ?? payload,
    clientPair, options.clientMode);
  return { iss, credential, proof, key: Buffer.from(options.key ?? clientKeyJson) };
}

test("signed claims respect issuer, lifetime and signing window, independent of retirement", async () => {
  const value = presentation();
  for (const [now, code] of [
    [iat * 1000 - 1, "denied"], [iat * 1000, "ok"], [claims.exp * 1000 - 1, "ok"], [claims.exp * 1000, "expired"],
  ]) {
    assert.equal((await verifyAdmission(value, mockTrust(issuerKey, { now: () => now }))).code, code);
  }
  for (const time of [iat - 1, iat + 1]) {
    const body = { ...claims, iat: time, exp: time + 3600 };
    assert.deepEqual(await verifyAdmission(presentation({ body }),
      mockTrust(issuerKey, { now: () => (iat + 1) * 1000 })), { code: "denied" });
  }
});

async function assertDenied(options) {
  const result = await verifyAdmission(presentation(options), mockTrust(issuerKey));
  assert.deepEqual(result, { code: "denied" });
}

test("a valid issuer signature cannot authorize a malformed header or claim", async () => {
  const text = JSON.stringify(claims);
  const { playIntegrity, cnf } = claims;
  for (const fields of [
    { alg: "none" }, { alg: "ML-DSA-65" }, { typ: "JWT" }, { jku: otherIssuer },
    ...["", "0", "0107", "+107", "107.0", "107\n", "9007199254740993", 107].map(kid => ({ kid })),
    ...["", "0", "017", "-17", "17.0", "17\n", "9007199254740992"].map(n => ({ kid: generation + "." + n })),
  ]) await assertDenied({ header: { ...tokenHeader, ...fields } });
  await assertDenied({ header: JSON.stringify(tokenHeader).replace('"kid":', '"kid":"107","kid":') });

  for (const fields of [
    { iss: iss + "/" }, { iss: otherIssuer }, { aud: otherIssuer }, { aud: [iss] },
    { iat: "1800000000" }, { exp: iat }, { exp: iat - 1 }, { exp: iat + 3601 },
    { exp: iat + 1.5 }, { cnf: { ...cnf, alg: clientJwk.alg } }, { cnf: {} },
    { rights: ["read"] }, { playIntegrity: null },
  ]) await assertDenied({ body: { ...claims, ...fields } });

  for (const fields of [
    { requestHash: mlDsaVector.requestHash }, { appIntegrity: {} }, { accountDetails: {} },
    { accountDetails: { appLicensingVerdict: 1 } }, { deviceIntegrity: null }, { deviceIntegrity: [] },
    { accountDetails: { appLicensingVerdict: "" } }, { accountDetails: { ...playIntegrity.accountDetails, extra: 1 } },
    { appIntegrity: { ...playIntegrity.appIntegrity, versionCode: "42" } },
    { deviceIntegrity: { deviceRecognitionVerdict: [7] } }, { deviceIntegrity: { deviceRecognitionVerdict: null } },
    ...["UNEVALUATED", "UNKNOWN", "OTHER", 42].map(appRecognitionVerdict => ({ appIntegrity: { appRecognitionVerdict } })),
  ]) await assertDenied({ body: { ...claims, playIntegrity: { ...playIntegrity, ...fields } } });

  for (const body of [
    "\ufeff" + text, text + " ",
    text.replace(`"iat":${iat}`, `"iat":${iat}.0`), text.replace('"iat":', `"iat":${iat},"iat":`),
    text.replace("PLAY_RECOGNIZED", "\\u0050LAY_RECOGNIZED"), text.replace('"jkt":', '"jkt":null,"jkt":'),
    JSON.stringify(Object.fromEntries(Object.entries(claims).reverse())),
  ]) await assertDenied({ body });
});

test("signed device fields may be unknown but must use the ordinary JSON encoding", async () => {
  const withDevice = device => JSON.stringify(claims).replace('"deviceIntegrity":{}', '"deviceIntegrity":' + device);
  const accepted = presentation({ body: withDevice('{"nested":[{"n":1}]}') });
  const facts = await verifyAdmission(accepted, mockTrust(issuerKey));
  assert.equal(facts.code, "ok");
  assert.deepEqual(facts.playIntegrity.deviceIntegrity, { nested: [{ n: 1 }] });
  for (const device of [
    '{"n":1,"n":2}', '{"nested":[{"n":1,"\\u006e":2}]}', '{"nested":[{"n":1,"n":2}]}',
    '{"n":1.0}', '{"n":9007199254740993}', '{"2":"b","1":"a"}',
    '{"n": 1}', '{"name":"\\u0061"}', '{"\\u0061":true}',
  ]) {
    await assertDenied({ body: withDevice(device) });
  }
});

test("binding the exact hash alone does not validate the client key", async () => {
  for (const change of [
    " " + clientKeyJson, clientKeyJson.replace('"alg":', '"alg":null,"alg":'), JSON.stringify({ ...clientJwk, d: "x" }),
    JSON.stringify({ ...clientJwk, pub: clientJwk.pub.slice(1) }), JSON.stringify({ ...clientJwk, alg: "ML-DSA-44" }),
    JSON.stringify({ crv: "P-256", kty: "EC", x: base64url(Buffer.alloc(32)), y: base64url(Buffer.alloc(32)) }),
    JSON.stringify({ ...clientJwk, pub: JSON.parse(mlDsaVector.key).pub }),
  ]) {
    await assertDenied({ key: change, body: { ...claims, cnf: { jkt: sha256(change) } } });
  }
});

test("admission checks the 4096-byte key limit before reporting expiry", async () => {
  const expired = mockTrust(issuerKey, { now: () => claims.exp * 1000 });
  for (const [size, code] of [[4096, "expired"], [4097, "denied"]]) {
    const key = "x".repeat(size);
    const value = presentation({ key, body: { ...claims, cnf: { jkt: sha256(key) } } });
    assert.deepEqual(await verifyAdmission(value, expired), { code });
  }
});

test("valid signatures still require pure ML-DSA with empty context for both roles", async () => {
  for (const mode of ["context", "prehash"]) {
    await assertDenied({ issuerMode: mode });
    await assertDenied({ clientMode: mode });
  }
});

test("Core authenticates service fields without imposing a service schema", async () => {
  for (const proofFields of [
    {}, { resource: 42, session: { actions: ["join"], extra: null } },
    { chal: 1, svc: "other/service", op: "READ", ctx: { id: 42 } },
  ]) {
    const result = await verifyAdmission(presentation({ proofFields }), mockTrust(issuerKey));
    assert.deepEqual(result, {
      code: "ok", jkt: claims.cnf.jkt, kid: issuerKey.kid, exp: claims.exp, playIntegrity: claims.playIntegrity,
    });
  }
});

test("Core requires canonical proofs with the reserved version, audience and credential hash", async () => {
  for (const options of [
    { proofHeader: { ...proofHeader, alg: "ES256" } }, { proofHeader: { ...proofHeader, typ: "ssv-access+jwt" } },
    { proofHeader: { ...proofHeader, kid: "7" } }, { proofHeader: { typ: proofHeader.typ, alg: clientJwk.alg } },
    { proofFields: { v: "1" } }, { proofFields: { v: 2 } }, { proofFields: { aud: otherIssuer } },
    { proofFields: { ath: sha256(mlDsaVector.credential) } },
    { proofFields: { v: undefined } }, { proofFields: { aud: undefined } }, { proofFields: { ath: undefined } },
    { edit: () => "null" }, { edit: () => "[]" },
    { edit: text => text.replace('"v":1', '"v":1.0') },
    { edit: text => text.replace('"v":', '"v":2,"v":') },
    { edit: text => text.replace("{", '{"session":{"id":41,"id":42},') },
    { edit: text => text.replace("example", "examp\\u006ce") },
  ]) await assertDenied(options);
});

test("malformed admission RPCs are unavailable before client data is checked", async () => {
  const valid = presentation();
  const trust = mockTrust(issuerKey);
  const { proof, ...missingProof } = valid;
  for (const request of [
    missingProof, { ...valid, extra: true }, { ...valid, expected: mlDsaVector.expected },
    { ...valid, credential: null }, { ...valid, key: clientKeyJson }, { ...valid, proof: null },
    { ...valid, iss: otherIssuer, credential: "" }, { ...valid, credential: "", key: null },
  ]) {
    assert.deepEqual(await verifyAdmission(request, trust), { code: "unavailable" });
  }
  assert.deepEqual(await verifyAdmission({ ...valid, credential: "" }, trust), { code: "denied" });
});

test("a different Core cannot verify a request or reactivate a grant with the same kid", async () => {
  const grant = { iss, kid: issuerKey.kid };
  const revoked = mockTrust(issuerKey, { read: async () => ({ ...snapshotFor(issuerKey), generation: otherGeneration }) });
  const other = mockTrust(issuerKey, {
    iss: otherIssuer, read: async () => ({ ...snapshotFor(issuerKey), iss: otherIssuer }),
  });
  const request = presentation();
  assert.deepEqual(await verifyAdmission(request, revoked), { code: "revoked" });
  assert.deepEqual(await checkGrantStatus(grant, revoked), { code: "revoked" });
  assert.deepEqual(await verifyAdmission(request, other), { code: "unavailable" });
  assert.deepEqual(await checkGrantStatus(grant, other), { code: "unavailable" });
  assert.deepEqual(await checkGrantStatus({ ...grant, iss: otherIssuer }, other), { code: "active" });
  const { iss: omitted, ...legacy } = request;
  assert.deepEqual(await verifyAdmission(legacy, revoked), { code: "unavailable" });
  assert.deepEqual(await checkGrantStatus({ kid: grant.kid }, revoked), { code: "unavailable" });
});

test("admission accepts 8192-byte credentials and rejects 8193 bytes", async () => {
  const playIntegrity = {
    appIntegrity: { appRecognitionVerdict: "UNRECOGNIZED_VERSION" },
    accountDetails: { appLicensingVerdict: "UNEVALUATED" },
    deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY", ""] },
  };
  const body = { ...claims, playIntegrity };
  // With this two-digit version the 120-byte encoded header leaves 4843
  // base64url characters for the last permitted payload (3632 raw bytes).
  const fill = 3632 - Buffer.byteLength(JSON.stringify(body));
  playIntegrity.deviceIntegrity.deviceRecognitionVerdict[1] = "x".repeat(fill);
  const value = presentation({ body });
  assert.equal(value.credential.length, 8192);
  const result = await verifyAdmission(value, mockTrust(issuerKey));
  assert.deepEqual(result, {
    code: "ok", kid: issuerKey.kid, jkt: claims.cnf.jkt, exp: claims.exp,
    playIntegrity,
  });
  playIntegrity.deviceIntegrity.deviceRecognitionVerdict[1] += "x";
  const oversized = presentation({ body });
  assert.equal(oversized.credential.length, 8193);
  assert.deepEqual(await verifyAdmission(oversized, mockTrust(issuerKey)), { code: "denied" });
});

test("admission accepts 8192-byte proofs and rejects 8193 bytes", async () => {
  // With this header and signature, 2792 payload bytes fill the proof limit.
  for (const [payloadBytes, proofBytes, code] of [[2792, 8192, "ok"], [2793, 8193, "denied"]]) {
    const request = presentation({
      proofFields: { note: "" },
      edit: text => text.replace('""', JSON.stringify("x".repeat(payloadBytes - text.length))),
    });
    assert.equal(request.proof.length, proofBytes);
    assert.equal((await verifyAdmission(request, mockTrust(issuerKey))).code, code);
  }
});

const active = snapshotFor(issuerKey);
const previous = snapshotFor({ ...issuerKey, kid: generation + ".16" });
const revoked = { ...active, generation: otherGeneration };

function trustWith(snapshot) {
  return mockTrust(issuerKey, {
    async read() {
      if (!snapshot) throw new Error("No trusted snapshot");
      return snapshot;
    },
  });
}

test("admission checks credential encoding after stops but before revocation or version lookup", async () => {
  const valid = presentation();
  const [header, payload, signature] = valid.credential.split(".");
  // One symbol cannot encode a byte. AB has nonzero unused bits.
  for (const malformed of ["A", "AB"]) {
    for (const credential of [`${header}.${malformed}.${signature}`, `${header}.${payload}.${malformed}`]) {
      const request = { ...valid, credential };
      for (const [state, code] of [[null, "unavailable"], [revoked, "denied"], [previous, "denied"]]) {
        assert.deepEqual(await verifyAdmission(request, trustWith(state)), { code });
      }
    }
  }

  // Canonical segments defer signature and claim checks until the key is known.
  for (const request of [
    presentation({ issuerMode: "corrupt" }),
    { ...valid, credential: `${header}.${payload}.AA` },
    presentation({ body: "invalid JSON" }),
  ]) {
    for (const [state, code] of [[revoked, "revoked"], [previous, "unavailable"], [active, "denied"]]) {
      assert.deepEqual(await verifyAdmission(request, trustWith(state)), { code });
    }
  }
});

test("binding errors precede expiry, and expiry precedes proof errors", async () => {
  const expired = mockTrust(issuerKey, { now: () => claims.exp * 1000 });
  const wrongBinding = presentation({ body: { ...claims, cnf: { jkt: mlDsaVector.jkt } } });
  assert.deepEqual(await verifyAdmission(wrongBinding, expired), { code: "denied" });
  const wrongAudience = presentation({ proofFields: { aud: otherIssuer } });
  assert.deepEqual(await verifyAdmission({ ...wrongAudience, proof: null }, expired), { code: "unavailable" });
  for (const request of [wrongAudience, { ...wrongAudience, proof: "" }]) {
    assert.deepEqual(await verifyAdmission(request, expired), { code: "expired" });
    assert.deepEqual(await verifyAdmission(request, mockTrust(issuerKey)), { code: "denied" });
  }
});

test("admission and grant status distinguish unknown versions from retired keys", async () => {
  const request = presentation();
  const grant = { iss, kid: issuerKey.kid };
  const successor = snapshotFor({ ...issuerKey, kid: generation + ".18" });
  for (const [state, verification, status] of [
    [null, "unavailable", "unavailable"],
    [revoked, "revoked", "revoked"],
    [previous, "unavailable", "unavailable"],
    [active, "ok", "active"],
    [successor, "denied", "active"],
  ]) {
    const trust = trustWith(state);
    assert.equal((await verifyAdmission(request, trust)).code, verification);
    assert.deepEqual(await checkGrantStatus(grant, trust), { code: status });
  }
  assert.deepEqual(await checkGrantStatus({ iss, kid: generation + ".9" }, trustWith(active)), { code: "active" });
  for (const kid of ["01", "0", "-1", "1.0", "1e1", 1, "9007199254740993", "10\n", null]) {
    assert.deepEqual(await checkGrantStatus({ iss, kid }, trustWith(active)), { code: "unavailable" });
  }
});
